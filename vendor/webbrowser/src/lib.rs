//! Takes the place of the crate with the same name. The egui library uses it to open
//! links, which the panel does not have, and the real one does not build here.

pub fn open(_url: &str) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}
