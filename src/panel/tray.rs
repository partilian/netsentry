//! The icon near the clock. It lives on a thread with its own invisible window.

use std::cell::{Cell, RefCell};
use std::sync::mpsc;

use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{PCWSTR, w};

use crate::feed::Level;

pub enum Event {
    Toggle,
    Open,
    Quit,
}

const CLICKED: u32 = WM_APP;
const SET_LEVEL: u32 = WM_APP + 1;
const OPEN: usize = 1;
const QUIT: usize = 2;

type Handler = Box<dyn Fn(Event)>;

thread_local! {
    static HANDLER: RefCell<Option<Handler>> = const { RefCell::new(None) };
    static LEVEL: Cell<Level> = const { Cell::new(Level::Unknown) };
    static RESTARTED: Cell<u32> = const { Cell::new(0) };
}

pub struct Tray(isize);

impl Tray {
    pub fn start(on_event: impl Fn(Event) + Send + 'static) -> Option<Tray> {
        let (ready, window) = mpsc::channel();
        std::thread::spawn(move || {
            HANDLER.set(Some(Box::new(on_event)));
            let window = create_window();
            let _ = ready.send(window.as_ref().map(|w| w.0 as isize));
            let Some(window) = window else { return };
            show(window, NIM_ADD);
            let mut message = MSG::default();
            // SAFETY: an ordinary message loop for the window of this thread.
            unsafe {
                while GetMessageW(&mut message, None, 0, 0).0 > 0 {
                    DispatchMessageW(&message);
                }
            }
        });
        window.recv().ok().flatten().map(Tray)
    }

    pub fn set_level(&self, level: Level) {
        self.post(SET_LEVEL, level as usize);
    }

    /// Removes the icon; Windows would leave it until the mouse passes over it.
    pub fn remove(&self) {
        // SAFETY: sending to a window that is gone fails without harm.
        unsafe { SendMessageW(HWND(self.0 as _), WM_CLOSE, WPARAM(0), LPARAM(0)) };
    }

    fn post(&self, message: u32, value: usize) {
        // SAFETY: as above, and the value is a plain number.
        let _ = unsafe { PostMessageW(HWND(self.0 as _), message, WPARAM(value), LPARAM(0)) };
    }
}

fn create_window() -> Option<HWND> {
    // SAFETY: the class name and the procedure live as long as the program.
    unsafe {
        let instance = GetModuleHandleW(None).ok()?;
        let class =
            WNDCLASSW { lpfnWndProc: Some(procedure), hInstance: instance.into(), lpszClassName: w!("NetSentryTray"), ..Default::default() };
        RegisterClassW(&class);
        RESTARTED.set(RegisterWindowMessageW(w!("TaskbarCreated")));
        // Not a message-only window: those do not hear that the taskbar has restarted.
        let style = WINDOW_STYLE::default();
        CreateWindowExW(WS_EX_TOOLWINDOW, w!("NetSentryTray"), w!("NetSentry"), style, 0, 0, 0, 0, None, None, instance, None).ok()
    }
}

unsafe extern "system" fn procedure(window: HWND, message: u32, wide: WPARAM, long: LPARAM) -> LRESULT {
    match message {
        CLICKED => match long.0 as u32 {
            WM_LBUTTONUP => send(Event::Toggle),
            WM_RBUTTONUP => menu(window),
            _ => {}
        },
        SET_LEVEL => {
            let levels = [Level::Unknown, Level::Calm, Level::Medium, Level::High];
            LEVEL.set(levels.into_iter().find(|l| *l as usize == wide.0).unwrap_or(Level::Unknown));
            show(window, NIM_MODIFY);
        }
        WM_CLOSE => {
            show(window, NIM_DELETE);
            // SAFETY: the window belongs to this thread.
            let _ = unsafe { DestroyWindow(window) };
        }
        // SAFETY: called on the thread of the message loop.
        WM_DESTROY => unsafe { PostQuitMessage(0) },
        other if other != 0 && other == RESTARTED.get() => show(window, NIM_ADD),
        // SAFETY: passes on what Windows gave us.
        _ => return unsafe { DefWindowProcW(window, message, wide, long) },
    }
    LRESULT(0)
}

fn send(event: Event) {
    HANDLER.with_borrow(|handler| {
        if let Some(handler) = handler {
            handler(event);
        }
    });
}

fn menu(window: HWND) {
    // SAFETY: the menu is used and destroyed here.
    let chosen = unsafe {
        let Ok(menu) = CreatePopupMenu() else { return };
        let _ = AppendMenuW(menu, MF_STRING, OPEN, w!("Open"));
        let _ = AppendMenuW(menu, MF_STRING, QUIT, w!("Quit"));
        let mut at = POINT::default();
        let _ = GetCursorPos(&mut at);
        // Without this the menu stays when the user clicks elsewhere.
        let _ = SetForegroundWindow(window);
        let chosen = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, at.x, at.y, 0, window, None);
        let _ = DestroyMenu(menu);
        chosen.0 as usize
    };
    match chosen {
        OPEN => send(Event::Open),
        QUIT => send(Event::Quit),
        _ => {}
    }
}

fn show(window: HWND, action: NOTIFY_ICON_MESSAGE) {
    let level = LEVEL.get();
    let tip = match level {
        Level::Unknown => "NetSentry: no data",
        Level::Calm => "NetSentry: all calm",
        Level::Medium => "NetSentry: something to check",
        Level::High => "NetSentry: dangerous connection",
    };
    // SAFETY: the structure is filled as Windows requires, and the icon is freed after Windows copied it.
    unsafe {
        let Some(icon) = draw(level) else { return };
        let mut data = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: window,
            uID: 1,
            uFlags: NIF_ICON | NIF_MESSAGE | NIF_TIP,
            uCallbackMessage: CLICKED,
            hIcon: icon,
            ..Default::default()
        };
        for (slot, unit) in data.szTip.iter_mut().zip(tip.encode_utf16().take(127)) {
            *slot = unit;
        }
        let _ = Shell_NotifyIconW(action, &data);
        let _ = DestroyIcon(icon);
    }
}

pub fn color(level: Level) -> [u8; 3] {
    match level {
        Level::Unknown => [140, 146, 156],
        Level::Calm => [62, 180, 110],
        Level::Medium => [240, 175, 50],
        Level::High => [230, 70, 70],
    }
}

/// A filled circle with soft edges.
fn draw(level: Level) -> Option<HICON> {
    const SIZE: usize = 32;
    let [r, g, b] = color(level);
    let mut pixels = Vec::with_capacity(SIZE * SIZE * 4);
    for i in 0..SIZE * SIZE {
        let (x, y) = ((i % SIZE) as f32 - 15.5, (i / SIZE) as f32 - 15.5);
        let alpha = (14.0 - x.hypot(y) + 0.5).clamp(0.0, 1.0);
        pixels.extend([b, g, r, (alpha * 255.0) as u8]);
    }
    let mask = [0u8; SIZE * SIZE / 8];
    // SAFETY: both arrays have the size that the dimensions call for.
    unsafe { CreateIcon(None, SIZE as i32, SIZE as i32, 1, 32, mask.as_ptr(), pixels.as_ptr()) }.ok()
}

/// True for the first panel of this user; the handle stays open until the program ends.
pub fn is_first() -> bool {
    use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError};
    use windows::Win32::System::Threading::CreateMutexW;
    let name: PCWSTR = w!("Local\\NetSentryPanel");
    // SAFETY: the name is a constant; the last error is read right after the call.
    unsafe { CreateMutexW(None, false, name).is_ok() && GetLastError() != ERROR_ALREADY_EXISTS }
}
