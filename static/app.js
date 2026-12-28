(function () {
  const $ = (s, r = document) => r.querySelector(s);
  const csrf = ($('meta[name=csrf-token]') || {}).content || '';

  /* ---------- navbar ---------- */
  const bar = $('#topbar'), toggle = $('#nav-toggle');
  const onScroll = () => bar && bar.classList.toggle('scrolled', window.scrollY > 24);
  onScroll(); window.addEventListener('scroll', onScroll, { passive: true });
  if (toggle) toggle.addEventListener('click', () => {
    const open = bar.classList.toggle('nav-open');
    toggle.setAttribute('aria-expanded', open); $('#mobile-menu').setAttribute('aria-hidden', !open);
  });
  const um = $('#usermenu'), umb = $('#usermenu-btn');
  if (umb) {
    umb.addEventListener('click', e => { e.stopPropagation(); um.classList.toggle('hidden'); });
    document.addEventListener('click', e => { if (!um.contains(e.target)) um.classList.add('hidden'); });
  }

  /* ---------- centered pop-ups ---------- */
  const queue = []; let showing = false;
  const ICON = {
    success: '<svg class="pop-icon" viewBox="0 0 90 90"><circle cx="45" cy="45" r="40"/><path d="M27 46l12 12 25-27"/></svg>',
    error: '<svg class="pop-icon" viewBox="0 0 90 90"><circle cx="45" cy="45" r="40"/><path d="M32 32l26 26M58 32L32 58"/></svg>',
    info: '<svg class="pop-icon" viewBox="0 0 90 90"><circle cx="45" cy="45" r="40"/><path d="M45 40v22M45 28v1"/></svg>'
  };
  const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  function next() {
    if (showing || !queue.length) return;
    showing = true;
    const p = queue.shift(), root = $('#popup-root'), el = document.createElement('div');
    el.className = 'pop-overlay';
    el.innerHTML = `<div class="pop-card pop-${p.type}" role="alertdialog" aria-modal="true" aria-labelledby="pt">
      ${ICON[p.type] || ICON.info}<h2 id="pt" class="font-display text-2xl font-bold">${esc(p.title)}</h2>
      <p class="mt-2 text-slate-600">${esc(p.message || '')}</p>
      <button type="button" class="btn-primary mt-6 w-full">${esc(p.button || 'OK')}</button></div>`;
    root.appendChild(el);
    const btn = $('button', el); btn.focus();
    const close = () => { el.remove(); showing = false; if (p.onClose) p.onClose(); next(); };
    btn.addEventListener('click', close);
    el.addEventListener('keydown', e => { if (e.key === 'Escape') close(); });
    el.addEventListener('click', e => { if (e.target === el) close(); });
  }
  const EW = window.EW = { popup(p) { queue.push(p); next(); }, csrf };

  const flash = $('#flash-popups');
  if (flash) JSON.parse(flash.textContent || '[]').forEach(m => {
    const [title, body] = m.split('||'); EW.popup({ type: 'success', title, message: body });
  });

  /* ---------- notifications: shown every time the user is online ---------- */
  const SHOWN = new Set(); let polling = false;
  const TYPE = { withdrawal_rejected: 'error' };
  const badge = $('#bell-badge');
  async function poll() {
    if (polling || !navigator.onLine || document.hidden) return;
    polling = true;
    try {
      const r = await fetch('/api/notifications/unseen', { headers: { Accept: 'application/json' }, credentials: 'same-origin' });
      if (!r.ok) return;
      const list = await r.json();
      if (badge) { badge.textContent = list.length; badge.classList.toggle('hidden', !list.length); }
      list.filter(n => !SHOWN.has(n.id)).forEach(n => {
        SHOWN.add(n.id);
        EW.popup({
          type: TYPE[n.kind] || (n.kind === 'withdrawal_request' || n.kind === 'new_request' ? 'info' : 'success'),
          title: n.title, message: n.body,
          button: n.kind === 'withdrawal_request' ? 'OK, I have seen it' : 'OK',
          onClose: () => fetch('/api/notifications/' + n.id + '/seen', { method: 'POST', headers: { 'X-CSRF-Token': csrf }, credentials: 'same-origin' })
            .then(() => { if (badge) { const c = Math.max((+badge.textContent || 1) - 1, 0); badge.textContent = c; badge.classList.toggle('hidden', !c); } })
        });
      });
    } catch (e) { /* offline: try again later */ } finally { polling = false; }
  }
  if (($('meta[name=poll]') || {}).content === '1') {
    poll(); setInterval(poll, 15000);
    window.addEventListener('online', poll);
    document.addEventListener('visibilitychange', () => { if (!document.hidden) poll(); });
  }

  /* ---------- deposit form: live fee preview ---------- */
  const amt = $('#deposit-amount');
  if (amt) {
    const pct = parseFloat(amt.dataset.fee || '5'), out = $('#fee-preview');
    const fmt = n => 'RWF ' + n.toLocaleString('en-US');
    const upd = () => {
      const g = parseInt((amt.value || '').replace(/\D/g, ''), 10);
      if (!g) { out.classList.add('hidden'); return; }
      const fee = Math.min(Math.round(g * pct / 100 + 1e-9), g - 1);
      out.classList.remove('hidden');
      $('#fp-gross').textContent = fmt(g); $('#fp-fee').textContent = '- ' + fmt(fee); $('#fp-net').textContent = fmt(g - fee);
    };
    amt.addEventListener('input', upd); upd();
    document.querySelectorAll('[data-quick]').forEach(b => b.addEventListener('click', () => { amt.value = b.dataset.quick; upd(); }));
    const ph = $('#deposit-phone');
    document.querySelectorAll('input[name=provider]').forEach(r => r.addEventListener('change', () => {
      if (ph && ph.dataset[r.value.toLowerCase()] && !ph.dataset.touched) ph.value = ph.dataset[r.value.toLowerCase()];
    }));
    if (ph) ph.addEventListener('input', () => ph.dataset.touched = '1');
  }

  /* ---------- guard against double submits ---------- */
  document.querySelectorAll('form[data-once]').forEach(f => f.addEventListener('submit', () => {
    const b = $('button[type=submit],button:not([type])', f); if (b) { setTimeout(() => b.disabled = true, 0); b.classList.add('opacity-60'); }
  }));

  /* ---------- page transition loader (point 15) ---------- */
  (function pageLoader() {
    const el = document.createElement('div');
    el.id = 'page-loader';
    el.innerHTML = `<div class="loader-box" role="status" aria-live="polite">
      <div class="loader-dots"><span></span><span></span><span></span></div>
      <div class="loader-bar"><i id="loader-fill"></i></div>
      <div class="loader-meta" id="loader-meta">Checking connection…</div>
    </div>`;
    document.body.appendChild(el);
    const fill = $('#loader-fill', el), meta = $('#loader-meta', el);
    let hideTimer = null;

    function connectionScore() {
      const c = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
      if (!c) return 3;
      const map = { 'slow-2g': 1, '2g': 2, '3g': 3, '4g': 4 };
      let s = map[c.effectiveType] || 3;
      if (c.downlink && c.downlink > 5) s = Math.min(5, s + 1);
      if (c.saveData) s = Math.max(1, s - 1);
      return Math.max(1, Math.min(5, s));
    }

    function show() {
      const score = connectionScore();
      const duration = 3000 + (5 - score) * 500; // 3–5 s based on quality
      meta.textContent = 'Connection quality ' + score + ' / 5 · loading…';
      fill.style.width = '0%';
      el.classList.add('active');
      const start = performance.now();
      function tick(t) {
        const p = Math.min(1, (t - start) / duration);
        fill.style.width = (p * 100).toFixed(1) + '%';
        if (p < 1 && el.classList.contains('active')) requestAnimationFrame(tick);
      }
      requestAnimationFrame(tick);
      clearTimeout(hideTimer);
      hideTimer = setTimeout(hide, duration);
    }
    function hide() {
      el.classList.remove('active');
      fill.style.width = '0%';
    }

    // Intercept same-origin navigation clicks
    document.addEventListener('click', e => {
      const a = e.target.closest('a[href]');
      if (!a) return;
      const href = a.getAttribute('href') || '';
      if (!href || href.startsWith('#') || href.startsWith('javascript:') || a.target === '_blank' || a.hasAttribute('download')) return;
      try {
        const u = new URL(a.href, location.href);
        if (u.origin !== location.origin) return;
      } catch (_) { return; }
      show();
    }, true);

    // Forms that navigate
    document.addEventListener('submit', e => {
      const f = e.target;
      if (f.method && f.method.toLowerCase() === 'get') show();
      else if (!f.hasAttribute('data-no-loader')) show();
    }, true);

    window.addEventListener('pageshow', hide);
    window.addEventListener('load', hide);
  })();
})();


/* Dark mode toggle */
(function () {
  function applyTheme(theme) {
    var root = document.documentElement;
    if (theme === "dark") root.classList.add("dark");
    else root.classList.remove("dark");
    try { localStorage.setItem("eduwallet-theme", theme); } catch (e) {}
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", theme === "dark" ? "#0B1522" : "#0A2540");
  }
  function currentTheme() {
    return document.documentElement.classList.contains("dark") ? "dark" : "light";
  }
  function toggleTheme() {
    applyTheme(currentTheme() === "dark" ? "light" : "dark");
  }
  document.addEventListener("DOMContentLoaded", function () {
    var btn = document.getElementById("theme-toggle");
    if (btn) btn.addEventListener("click", toggleTheme);
  });
})();
