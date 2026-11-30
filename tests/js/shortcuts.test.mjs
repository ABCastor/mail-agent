// The search shortcuts in mail_agent/static/casella.js, run against a small stand-in DOM.
// Run by tests/test_v1_page_shortcuts.py; prints "ok <n>" and exits 0 when every case holds.
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';

const source = readFileSync(new URL('../../mail_agent/static/casella.js', import.meta.url), 'utf8');

function load({ platform = 'MacIntel', searchPage = false, popover = true } = {}) {
  const listeners = {};
  const doc = { listeners };
  const el = (tag, extra = {}) => {
    const node = {
      tagName: tag.toUpperCase(), attrs: {}, dataset: {}, hidden: false, isContentEditable: false, events: {},
      setAttribute(k, v) { this.attrs[k] = String(v); }, getAttribute(k) { return this.attrs[k] ?? null; },
      addEventListener(type, fn) { (this.events[type] ||= []).push(fn); },
      dispatch(type, event) { for (const fn of this.events[type] || []) fn(event); },
      focus() { doc.activeElement = this; }, select() { this.selected = true; },
      contains(other) { return other === this || (this.kids || []).includes(other); },
      ...extra,
    };
    return node;
  };
  const body = el('body');
  const input = el('input', { id: 'global-search-input' });
  const panel = el('div', { id: 'find', open: false, kids: [input],
    matches(selector) { return selector === ':popover-open' && this.open; } });
  if (popover) {
    panel.showPopover = function () { this.dispatch('beforetoggle', { newState: 'open' }); this.open = true; this.dispatch('toggle', { newState: 'open' }); };
    panel.hidePopover = function () { this.open = false; if (this.contains(doc.activeElement)) doc.activeElement = body; this.dispatch('toggle', { newState: 'closed' }); };
  }
  const lens = el('button');
  const slashHint = el('kbd', { hidden: true, dataset: { shortcut: 'slash' }, textContent: '/' });
  const paletteHint = el('kbd', { hidden: true, dataset: { shortcut: 'palette' }, textContent: '⌘K' });
  const pageField = searchPage ? el('input', { id: 'search-input' }) : null;
  const button = el('button');
  const byId = { find: panel, 'global-search-input': input, ...(pageField ? { 'search-input': pageField } : {}) };
  Object.assign(doc, {
    activeElement: body, body, documentElement: el('html'),
    addEventListener(type, fn) { (listeners[type] ||= []).push(fn); },
    getElementById(id) { return byId[id] || null; },
    querySelector(selector) { return selector === '.find-lens' ? lens : null; },
    querySelectorAll(selector) { return selector === '[data-shortcut]' ? [slashHint, paletteHint] : []; },
    contains(node) { return [body, input, panel, lens, button, pageField].includes(node); },
  });
  const assigned = [];
  const context = vm.createContext({
    document: doc, navigator: { platform }, location: { href: 'http://127.0.0.1/settings', origin: 'http://127.0.0.1', assign: url => assigned.push(url) },
    window: { scrollBy() {} }, URL, WeakSet, setTimeout, Promise,
  });
  vm.runInContext(source, context);
  const key = (init, target = body) => {
    const event = { key: '', metaKey: false, ctrlKey: false, altKey: false, shiftKey: false, isComposing: false, defaultPrevented: false, target, ...init,
      preventDefault() { this.defaultPrevented = true; } };
    for (const fn of listeners.keydown || []) fn(event);
    return event;
  };
  return { doc, body, input, panel, lens, slashHint, paletteHint, pageField, button, key, assigned };
}

let n = 0;
const test = (name, fn) => { fn(); n += 1; };

test('hints and the accessible shortcut appear once the script runs (Mac)', () => {
  const t = load();
  assert.equal(t.slashHint.hidden, false);
  assert.equal(t.paletteHint.hidden, false);
  assert.equal(t.paletteHint.textContent, '⌘K');
  assert.equal(t.lens.getAttribute('aria-keyshortcuts'), '/ Meta+K');
  assert.match(t.lens.getAttribute('aria-label'), /^Search everything \(\/ or ⌘K\)$/);
});

test('without a Command key the hint says Ctrl K', () => {
  const t = load({ platform: 'Win32' });
  assert.equal(t.paletteHint.textContent, 'Ctrl K');
  assert.equal(t.lens.getAttribute('aria-keyshortcuts'), '/ Control+K');
});

test('slash opens the search and puts the cursor in it', () => {
  const t = load();
  const event = t.key({ key: '/' });
  assert.equal(event.defaultPrevented, true);
  assert.equal(t.panel.open, true);
  assert.equal(t.doc.activeElement, t.input);
  assert.equal(t.input.selected, true);
});

test('slash while typing in a field types a slash', () => {
  const t = load();
  const field = { tagName: 'INPUT', isContentEditable: false };
  const event = t.key({ key: '/' }, field);
  assert.equal(event.defaultPrevented, false);
  assert.equal(t.panel.open, false);
});

test('Cmd+K opens it from anywhere, even inside a field', () => {
  const t = load();
  const event = t.key({ key: 'k', metaKey: true }, { tagName: 'TEXTAREA' });
  assert.equal(event.defaultPrevented, true);
  assert.equal(t.panel.open, true);
});

test('Ctrl+K opens it; in a Mac text field Ctrl+K stays the field\'s own', () => {
  const pc = load({ platform: 'Linux x86_64' });
  assert.equal(pc.key({ key: 'K', ctrlKey: true }, { tagName: 'INPUT' }).defaultPrevented, true);
  assert.equal(pc.panel.open, true);
  const mac = load();
  assert.equal(mac.key({ key: 'k', ctrlKey: true }, { tagName: 'INPUT' }).defaultPrevented, false);
  assert.equal(mac.key({ key: 'k', ctrlKey: true }).defaultPrevented, true);
});

test('Shift, Alt and plain K do nothing', () => {
  const t = load();
  for (const init of [{ key: 'k' }, { key: 'k', metaKey: true, shiftKey: true }, { key: 'k', metaKey: true, altKey: true }, { key: '/', ctrlKey: true }]) {
    assert.equal(t.key(init).defaultPrevented, false);
  }
  assert.equal(t.panel.open, false);
});

test('Esc closes it and focus goes back where it was', () => {
  const t = load();
  t.button.focus();
  t.key({ key: 'k', metaKey: true }, t.button);
  assert.equal(t.doc.activeElement, t.input);
  t.panel.hidePopover();   // the native popover's own Esc
  assert.equal(t.doc.activeElement, t.button);
});

test('on the search page the keys go to its own field', () => {
  const t = load({ searchPage: true });
  t.key({ key: '/' });
  assert.equal(t.doc.activeElement, t.pageField);
  assert.equal(t.panel.open, false);
});

test('a browser without popovers goes to the search page', () => {
  const t = load({ popover: false });
  t.key({ key: '/' });
  assert.deepEqual(t.assigned, ['/search']);
});

console.log(`ok ${n}`);
