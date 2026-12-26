// Aegis client-side helpers. No inline scripts are used anywhere (enforced by CSP).
// Note: these checks are for convenience only; the server re-validates everything.
(function () {
  'use strict';
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const csrf = $('meta[name="csrf-token"]')?.content || '';

  document.addEventListener('DOMContentLoaded', () => {
    // ---- show / hide password ----
    $$('[data-reveal]').forEach((btn) => btn.addEventListener('click', () => {
      const input = btn.parentElement.querySelector('input');
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      btn.classList.toggle('on', show);
      btn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
    }));

    // ---- password strength meter + rule checklist ----
    $$('input[data-strength]').forEach((input) => {
      const field = input.closest('.field');
      const ui = $('[data-strength-ui]', field);
      const label = $('.strength-label', field);
      const rules = {
        length: (p) => p.length >= 12, lower: (p) => /[a-z]/.test(p), upper: (p) => /[A-Z]/.test(p),
        digit: (p) => /[0-9]/.test(p), symbol: (p) => /[^A-Za-z0-9]/.test(p),
      };
      const update = () => {
        const p = input.value;
        let passed = 0;
        for (const [name, test] of Object.entries(rules)) {
          const ok = test(p); if (ok) passed++;
          $(`[data-rule="${name}"]`, field)?.classList.toggle('ok', ok);
        }
        let level = 0;
        if (p.length) level = 1;
        if (passed >= 4 && p.length >= 10) level = 2;
        if (passed === 5) level = 3;
        if (passed === 5 && p.length >= 16) level = 4;
        ui.dataset.level = level;
        label.textContent = ['Password strength', 'Weak', 'Fair', 'Strong', 'Excellent'][level];
      };
      input.addEventListener('input', update);
      update();
    });

    // ---- confirm password match ----
    $$('input[data-confirm]').forEach((confirm) => {
      const form = confirm.form;
      const pw = $('input[data-strength]', form);
      const msg = $('[data-confirm-msg]', form);
      const check = () => { if (confirm.value) msg.hidden = confirm.value === pw.value; };
      confirm.addEventListener('input', check);
      pw?.addEventListener('input', check);
    });

    // ---- OTP inputs: digits only for 6-digit codes, auto-submit when complete ----
    $$('.otp-input').forEach((input) => input.addEventListener('input', () => {
      if (input.maxLength === 6) input.value = input.value.replace(/\D/g, '').slice(0, 6);
      const visible = input.form.querySelectorAll('input:not([type=hidden])').length;
      if (/^\d{6}$/.test(input.value) && visible === 1) input.form.requestSubmit();
    }));

    // ---- prevent double submission ----
    $$('form[method="post"]').forEach((f) => f.addEventListener('submit', () => {
      setTimeout(() => $$('button', f).forEach((b) => (b.disabled = true)), 0);
    }));

    // ---- copy backup codes ----
    $$('[data-copy]').forEach((btn) => btn.addEventListener('click', async () => {
      const text = $$('code', $(btn.dataset.copy)).map((c) => c.textContent).join('\n');
      try { await navigator.clipboard.writeText(text); btn.textContent = 'Copied ✓'; } catch { btn.textContent = 'Copy failed'; }
    }));

    // ---- score ring & bar chart (set via CSSOM, which CSP allows) ----
    $$('.ring[data-score]').forEach((ring) => {
      const s = Number(ring.dataset.score);
      ring.dataset.tone = s >= 80 ? 'ok' : s >= 50 ? 'warn' : 'bad';
      requestAnimationFrame(() => { $('.ring-fg', ring).style.strokeDasharray = `${s} 100`; });
    });
    $$('.bar[data-h]').forEach((bar) => requestAnimationFrame(() => { bar.style.height = `${bar.dataset.h}%`; }));

    // ---- mobile sidebar ----
    $('#menu-btn')?.addEventListener('click', () => $('#sidebar').classList.toggle('open'));

    // ---- idle session timeout ----
    const idleMeta = $('meta[name="session-idle"]');
    if (idleMeta) sessionTimer(Number(idleMeta.content));
  });

  function sessionTimer(idleSeconds) {
    const chip = $('#session-left');
    const toast = $('#timeout-toast');
    const count = $('#timeout-count');
    let deadline = Date.now() + idleSeconds * 1000;
    const fmt = (s) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
    const expire = () => { window.location.href = '/login'; };

    const sync = () => fetch('/session/status', { credentials: 'same-origin' })
      .then((r) => r.json())
      .then((d) => { if (!d.authenticated) return expire(); deadline = Date.now() + d.remaining * 1000; })
      .catch(() => {});

    $('#timeout-stay')?.addEventListener('click', () => {
      fetch('/session/ping', { method: 'POST', credentials: 'same-origin', headers: { 'X-CSRF-Token': csrf, Accept: 'application/json' } })
        .then((r) => r.json())
        .then((d) => { if (!d.authenticated) return expire(); deadline = Date.now() + d.remaining * 1000; toast.hidden = true; })
        .catch(expire);
    });

    let expiring = false;
    const tick = () => {
      const left = Math.max(0, Math.round((deadline - Date.now()) / 1000));
      if (chip) { chip.textContent = fmt(left); chip.parentElement.classList.toggle('low', left <= 60); }
      if (toast) {
        if (left <= 60 && toast.hidden) { toast.hidden = false; sync(); }
        else if (left > 60 && !toast.hidden) toast.hidden = true;
        if (!toast.hidden) count.textContent = left;
      }
      if (left === 0 && !expiring) {
        expiring = true;
        sync().then(() => { expiring = false; if (deadline <= Date.now()) expire(); });
      }
    };
    tick();
    setInterval(tick, 1000);
    setInterval(sync, 60_000); // another tab may have kept the session alive
  }
})();
