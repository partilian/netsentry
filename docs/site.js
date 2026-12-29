// Copy buttons, and the demo of the panel. Everything in the demo is invented.
{
  for (const box of document.querySelectorAll('.code')) {
    const button = document.createElement('button');
    button.type = 'button'; button.className = 'copy'; button.textContent = 'Copy';
    button.onclick = async () => {
      try { await navigator.clipboard.writeText(box.querySelector('code').textContent); button.textContent = 'Copied'; }
      catch { button.textContent = 'Press Ctrl+C'; getSelection().selectAllChildren(box.querySelector('code')); }
      setTimeout(() => button.textContent = 'Copy', 1800);
    };
    box.append(button);
  }

  const miner = { name: 'updater-helper.exe', risk: 'high', why: 'Address of mining pool xmr.example.net', to: [['203.0.113.7:10128', 2.9], ['203.0.113.9:443', 0]] };
  const tool = { name: 'tool.exe', risk: 'medium', why: 'Port 3333 is common for mining pools', to: [['198.51.100.20:3333', .4], ['198.51.100.21:443', 0]] };
  const usual = [
    { name: 'browser.exe', to: [['192.0.2.23:443', 714], ['192.0.2.19:443', 573], ['192.0.2.13:443', 392], ['192.0.2.10:443', 9]] },
    { name: 'mail.exe', to: [['192.0.2.60:993', 1.2], ['192.0.2.61:587', 0]] },
    { name: 'sshd.exe', to: [['192.0.2.77:22', .4]], incoming: true },
    { name: 'music.exe', to: [['192.0.2.90:443', 41], ['192.0.2.91:443', 0]] },
  ];
  const states = {
    calm: { title: 'All calm', apps: usual, text: 'Every program is listed with its addresses and speed, the fastest on top. The strip at the edge of the screen stays green, and you can forget about it.' },
    medium: { title: 'Something suspicious', apps: [tool, ...usual], text: 'A program has connected to a port that mining pools like to use. Ordinary programs use it too, so this is a hint to look closer, not a verdict.' },
    high: { title: 'Looks like a miner', apps: [miner, tool, ...usual], text: 'A program talks to the address of a known mining pool. It moves to the top, opened, with the reason. The strip and the icon near the clock turn red.' },
  };
  const speed = kb => kb >= 1000 ? (kb / 1024).toFixed(1) + ' MB/s' : kb >= 1 ? kb.toFixed(1) + ' KB/s' : Math.round(kb * 1024) + ' B/s';
  const words = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
  const wobble = kb => kb * (.8 + Math.random() * .4);
  const toggled = {};
  let level = 'high';

  function draw(panel) {
    const { title, apps } = states[level];
    const row = (app, i) => {
      const open = toggled[app.name] ?? !!app.risk, risk = app.risk ?? '';
      return `<button type="button" class="app ${risk}" data-name="${app.name}" aria-expanded="${open}"><b>${app.name}</b><span class="v"></span><small>${words(app.to.length, 'connection')}</small>${risk ? `<span class="w">${risk} risk</span>` : ''}</button>
        <div class="tos" ${open ? '' : 'hidden'}><div>${app.to.map(([to, kb]) => `<div class="to ${kb ? risk : ''}"><span>${app.incoming ? '←' : '→'} ${to}</span><span data-kb="${kb}"></span></div>`).join('')}${app.why ? `<p class="why">${app.why}</p>` : ''}</div></div>`;
    };
    panel.innerHTML = `<header><i class="dot"></i>${title}</header><div class="speeds"><div><span>Download</span><strong></strong></div><div><span>Upload</span><strong></strong></div></div>
      <div class="count">${words(apps.length, 'program')}, ${words(apps.reduce((n, a) => n + a.to.length, 0), 'connection')}</div><div class="apps">${apps.map(row).join('')}</div>`;
    tick(panel);
  }

  function tick(panel) {
    let total = 0;
    for (const app of panel.querySelectorAll('.app')) {
      let sum = 0;
      for (const cell of app.nextElementSibling.querySelectorAll('[data-kb]')) {
        const kb = wobble(+cell.dataset.kb);
        cell.textContent = kb ? speed(kb) : '';
        sum += kb;
      }
      app.querySelector('.v').textContent = speed(sum);
      total += sum;
    }
    const [down, up] = panel.querySelectorAll('.speeds strong');
    down.textContent = speed(total * .97); up.textContent = speed(total * .03);
  }

  const panels = [...document.querySelectorAll('.panel')];
  const demo = document.querySelector('.screen .panel');
  function show(next) {
    level = next;
    document.documentElement.dataset.level = level;
    document.querySelector('.explain').textContent = states[level].text;
    panels.forEach(draw);
  }
  if (demo) {
    demo.addEventListener('click', event => {
      const app = event.target.closest('.app');
      if (!app) return;
      const open = app.getAttribute('aria-expanded') !== 'true';
      toggled[app.dataset.name] = open;
      app.setAttribute('aria-expanded', open);
      app.nextElementSibling.hidden = !open;
    });
    for (const input of document.querySelectorAll('.dock input')) input.addEventListener('change', () => show(input.value));
    show(document.querySelector('.dock input:checked').value);
    if (!matchMedia('(prefers-reduced-motion: reduce)').matches) setInterval(() => document.hidden || panels.forEach(tick), 1500);
  }
  const tilt = document.querySelector('.tilt');
  if (tilt) {
    const fit = () => tilt.style.setProperty('--fit', Math.min(1.12, Math.max(.5, innerWidth / 1280)));
    fit(); addEventListener('resize', fit);
  }
}
