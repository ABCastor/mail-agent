// Casella Mail Agent: the search shortcuts and in-place changes, the pages' one script.
// Same origin only (script-src 'self'), loaded with defer. Every page works without it:
// the lens still opens the search, and every change is still a plain form post.
(() => {
  'use strict';
  const doc = document;
  const platform = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || navigator.userAgent || '';
  const mac = /Mac|iPhone|iPad|iPod/i.test(platform);
  const PALETTE = mac ? '⌘K' : 'Ctrl K';

  // ---- Search from the keyboard: "/" when not typing, Cmd+K or Ctrl+K always, Esc closes ----

  const typing = el => !!el && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName || ''));
  let returnTo = null;

  function openSearch() {
    const own = doc.getElementById('search-input');   // the search page's own field
    if (own) { own.focus(); own.select(); return; }
    const panel = doc.getElementById('find');
    const input = doc.getElementById('global-search-input');
    if (!panel || !input || typeof panel.showPopover !== 'function') { location.assign('/search'); return; }
    if (!panel.matches(':popover-open')) {
      returnTo = doc.activeElement;
      panel.showPopover();
    }
    input.focus();
    input.select();
  }

  function onKey(e) {
    if (e.defaultPrevented || e.isComposing) return;
    const k = e.key === 'k' || e.key === 'K';
    // Ctrl+K in a Mac text field is the system's delete-to-end-of-line: leave it to the field.
    const palette = k && !e.altKey && !e.shiftKey && (e.metaKey || (e.ctrlKey && !(mac && typing(e.target))));
    const slash = e.key === '/' && !e.metaKey && !e.ctrlKey && !e.altKey && !typing(e.target);
    if (!palette && !slash) return;
    e.preventDefault();
    openSearch();
  }

  const bound = new WeakSet();
  function bind() {
    for (const hint of doc.querySelectorAll('[data-shortcut]')) {
      if (hint.dataset.shortcut === 'palette') hint.textContent = PALETTE;
      hint.hidden = false;
    }
    const lens = doc.querySelector('.find-lens');
    if (lens) {
      lens.setAttribute('aria-keyshortcuts', mac ? '/ Meta+K' : '/ Control+K');
      lens.setAttribute('aria-label', `Search everything (/ or ${mac ? '⌘K' : 'Ctrl+K'})`);
    }
    const panel = doc.getElementById('find');
    if (panel && !bound.has(panel)) {
      bound.add(panel);
      panel.addEventListener('beforetoggle', e => {
        if (e.newState === 'open' && !returnTo) returnTo = doc.activeElement;
      });
      panel.addEventListener('toggle', e => {
        const input = doc.getElementById('global-search-input');
        if (e.newState === 'open') { if (input) { input.focus(); input.select(); } return; }
        const back = returnTo;
        returnTo = null;
        const now = doc.activeElement;
        // Esc or a close from inside: focus goes back where it was. A click elsewhere keeps its own focus.
        if (back && back !== doc.body && doc.contains(back) && (!now || now === doc.body || panel.contains(now))) {
          back.focus({ preventScroll: true });
        }
      });
    }
  }

  doc.addEventListener('keydown', onKey);
  bind();

  // ---- In-place changes: a permission, a decision or the theme, without reloading the page ----

  const IN_PLACE = /^\/settings\/permissions(\/default|\/follow-default)?$|^\/approvals\/[^/]+\/(approve|reject|approve-always)$/;

  // Read the form's attributes, never form.action: these forms carry an input named "action",
  // which the DOM exposes in its place.
  function eligible(form) {
    if (form.dataset.native || typeof fetch !== 'function' || typeof DOMParser !== 'function') return false;
    const url = new URL(form.getAttribute('action') || '', location.href);
    if (url.origin !== location.origin) return false;
    const method = (form.getAttribute('method') || 'get').toLowerCase();
    return method === 'post' ? IN_PLACE.test(url.pathname) : form.classList.contains('theme-form');
  }

  function fields(form, submitter) {
    let data;
    try { data = new FormData(form, submitter || undefined); } catch {
      data = new FormData(form);
      if (submitter && submitter.name) data.append(submitter.name, submitter.value);
    }
    return new URLSearchParams(data);
  }

  function native(form, submitter) {
    // Anything unexpected goes the plain way, exactly as it would without this script.
    form.dataset.native = '1';
    if (!form.isConnected) { location.reload(); return; }
    if (typeof form.requestSubmit === 'function') form.requestSubmit(submitter || undefined); else form.submit();
  }

  function showNotice(text) {
    const old = doc.querySelector('.toast');
    if (old) old.remove();
    const toast = doc.createElement('p');
    toast.className = 'toast';
    toast.setAttribute('aria-hidden', 'true');   // the page's own notice already speaks (role=alert)
    toast.textContent = text;
    doc.body.appendChild(toast);
    setTimeout(() => toast.remove(), 6000);
  }

  // Patch the page in place: keep every node that is still the same element and change only what
  // differs. Replacing the whole page re-lays out all 190 rows (60ms on five mailboxes); a patch
  // touches the row that changed. A fold keeps whatever state the person left it in.
  function morph(from, to) {
    if (from.nodeType !== 1) {
      if (from.nodeValue !== to.nodeValue) from.nodeValue = to.nodeValue;
      return;
    }
    for (const { name } of [...from.attributes]) {
      if (!to.hasAttribute(name) && !(name === 'open' && from.tagName === 'DETAILS')) from.removeAttribute(name);
    }
    for (const { name, value } of [...to.attributes]) {
      if (name === 'open' && from.tagName === 'DETAILS') continue;
      if (from.getAttribute(name) !== value) from.setAttribute(name, value);
    }
    if (from.tagName === 'DETAILS' && !from.hasAttribute('open') && to.hasAttribute('open')) from.open = true;
    const incoming = [...to.childNodes];
    for (let i = 0; i < incoming.length; i++) {
      const old = from.childNodes[i];
      const next = incoming[i];
      if (!old) from.appendChild(next);
      else if (old.nodeType !== next.nodeType || old.nodeName !== next.nodeName || (old.id || '') !== (next.id || '')) old.replaceWith(next);
      else morph(old, next);
    }
    while (from.childNodes.length > incoming.length) from.lastChild.remove();
  }

  function swap(html, anchorId, anchorTop, focusWas) {
    const next = new DOMParser().parseFromString(html, 'text/html');
    const incoming = next.querySelector('.wrap');
    const wrap = doc.querySelector('.wrap');
    if (!incoming || !wrap) return false;
    const openFolds = [...wrap.querySelectorAll('details.perms[open]')]
      .map(d => d.closest('article[id]')).filter(Boolean).map(a => a.id);
    const choice = next.documentElement.getAttribute('data-theme-choice');
    if (choice) doc.documentElement.setAttribute('data-theme-choice', choice);
    if (next.title) doc.title = next.title;
    try { morph(wrap, incoming); } catch { wrap.replaceChildren(...incoming.childNodes); }
    for (const id of openFolds) {
      const fold = doc.getElementById(id) && doc.getElementById(id).querySelector('details.perms');
      if (fold) fold.open = true;
    }
    const row = anchorId && doc.getElementById(anchorId);
    if (row) {
      const fold = row.closest('details:not([open])');
      if (fold) fold.open = true;
      // A row that changed lane (into or out of a mailbox's exceptions) stays under the pointer.
      window.scrollBy(0, row.getBoundingClientRect().top - anchorTop);
      row.classList.add('just-set');
      if (focusWas === 'seg') {
        const on = row.querySelector('.seg .on');
        if (on) { on.tabIndex = -1; on.focus({ preventScroll: true }); }
      }
    }
    if (focusWas === 'theme') {
      const toggle = doc.querySelector('.theme-toggle');
      if (toggle) toggle.focus({ preventScroll: true });
    }
    const notice = doc.querySelector('.wrap > main > p.note[role="alert"]');
    if (notice && notice.getBoundingClientRect().bottom < 0) showNotice(notice.textContent);
    bind();
    return true;
  }

  async function send(form, submitter, body, anchorId, anchorTop, focusWas) {
    const method = (form.getAttribute('method') || 'get').toUpperCase();
    const url = new URL(form.getAttribute('action') || '', location.href);
    const init = { credentials: 'same-origin' };
    if (method === 'POST') {
      init.method = 'POST';
      init.body = body;
    } else {
      for (const [key, value] of body) url.searchParams.set(key, value);
    }
    let response;
    try { response = await fetch(url, init); } catch { native(form, submitter); return; }
    if (!(response.headers.get('content-type') || '').includes('text/html')) { native(form, submitter); return; }
    if (!swap(await response.text(), anchorId, anchorTop, focusWas)) native(form, submitter);
  }

  let queue = Promise.resolve();
  doc.addEventListener('submit', e => {
    const form = e.target;
    if (!form || form.tagName !== 'FORM' || !eligible(form)) return;
    e.preventDefault();
    if (form.dataset.sending) return;   // a second click on the same form while the first is on its way
    form.dataset.sending = '1';
    const submitter = e.submitter || null;
    const body = fields(form, submitter);
    const anchor = form.closest('.perm');
    const anchorId = anchor ? anchor.id : '';
    const anchorTop = anchor ? anchor.getBoundingClientRect().top : 0;
    const active = doc.activeElement;
    const focusWas = active && active.closest && active.closest('.seg') ? 'seg'
      : active && active.classList && active.classList.contains('theme-toggle') ? 'theme' : '';
    // Show the answer at once; the page the server sends back replaces it with the truth.
    const seg = form.closest('.seg');
    if (seg && submitter) {
      const on = seg.querySelector('.on');
      if (on) on.classList.add('leaving');
      submitter.classList.add('arriving');
    }
    const card = form.closest('.pend');
    if (card) card.classList.add('deciding');
    if (form.classList.contains('theme-form') && submitter && /^(light|dark|system)$/.test(submitter.value)) {
      doc.documentElement.setAttribute('data-theme-choice', submitter.value);
    }
    queue = queue.then(() => send(form, submitter, body, anchorId, anchorTop, focusWas))
      .catch(() => native(form, submitter));
  });

  // ---- The tab's knot stretches only when it travels from one tab to another ----
  // Leaving a page where no tab is marked (Search), the next page's knot simply appears instead of pulsing in place: the
  // page being left says whether it had a knot, the page arriving reads it as it is revealed (the logbook's theme.js).
  const KNOT = 'knot-from';
  if (typeof window.addEventListener === 'function') window.addEventListener('pageswap', e => {
    if (!e.viewTransition) return;
    const at = doc.querySelector('.nav a[aria-current]');
    try { sessionStorage.setItem(KNOT, at && at.getClientRects().length ? 'tab' : 'none'); } catch (_) { /* private mode */ }
  });
  if (typeof window.addEventListener === 'function') window.addEventListener('pagereveal', e => {
    let from = null;
    try { from = sessionStorage.getItem(KNOT); sessionStorage.removeItem(KNOT); } catch (_) { /* private mode */ }
    if (!e.viewTransition || from !== 'none') return;
    doc.documentElement.classList.add('knot-arrives');
    e.viewTransition.finished.finally(() => doc.documentElement.classList.remove('knot-arrives'));
  });
})();
