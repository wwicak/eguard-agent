// Drives src/manager.html in Chromium over CDP, without npm packages.
// Set CHROME=<path> to use another browser.
import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const html = readFileSync(new URL('../../src/manager.html', import.meta.url), 'utf8');
const shots = process.argv[2];
if (shots) mkdirSync(shots, { recursive: true });
let passed = 0, failed = 0;
const ok = (cond, name, info = '') => { cond ? passed++ : failed++; console.log((cond ? 'ok   ' : 'FAIL ') + name + (cond || info === '' ? '' : ' :: ' + (typeof info === 'string' ? info : JSON.stringify(info)))); };
const wait = ms => new Promise(r => setTimeout(r, ms));

// ---- CDP ----
const profile = mkdtempSync(join(tmpdir(), 'manager-audit-'));
const chrome = spawn(process.env.CHROME || process.env.HOME + '/.cache/ms-playwright/chromium-1208/chrome-linux64/chrome',
  ['--headless=new', '--no-sandbox', '--remote-debugging-port=0', '--user-data-dir=' + profile, 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
const host = await new Promise(r => { let b = ''; chrome.stderr.on('data', d => { b += d; const m = b.match(/ws:\/\/([^/]+)\//); if (m) r(m[1]); }); });
const target = (await (await fetch(`http://${host}/json`)).json()).find(x => x.type === 'page');
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise(r => { ws.onopen = r; });
let seq = 0, confirmAnswer = true;
const calls = new Map(), pageErrors = [], dialogs = [];
const cdp = (method, params = {}) => new Promise(r => { calls.set(++seq, r); ws.send(JSON.stringify({ id: seq, method, params })); });
ws.onmessage = e => {
  const m = JSON.parse(e.data);
  if (calls.has(m.id)) { calls.get(m.id)(m.result); calls.delete(m.id); }
  if (m.method === 'Runtime.exceptionThrown') pageErrors.push(m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text);
  if (m.method === 'Page.javascriptDialogOpening') { dialogs.push(m.params.message); cdp('Page.handleJavaScriptDialog', { accept: confirmAnswer }); }
};
const ev = async x => {
  const r = await cdp('Runtime.evaluate', { expression: x, returnByValue: true, awaitPromise: true, userGesture: true });
  if (r.exceptionDetails) throw new Error(x.slice(0, 120) + ' -> ' + (r.exceptionDetails.exception?.description || r.exceptionDetails.text));
  return r.result.value;
};
const size = (w, h, zoom = 1) => cdp('Emulation.setDeviceMetricsOverride', { width: Math.round(w / zoom), height: Math.round(h / zoom), deviceScaleFactor: zoom, mobile: false });
const shot = async name => { if (shots) writeFileSync(join(shots, name + '.png'), Buffer.from((await cdp('Page.captureScreenshot', { format: 'png' })).data, 'base64')); };
const KEYS = { Tab: 9, Enter: 13, Escape: 27, ' ': 32, End: 35, Home: 36, ArrowUp: 38, ArrowDown: 40 };
const key = async (k, modifiers = 0) => {
  const base = { key: k, code: k === ' ' ? 'Space' : k, windowsVirtualKeyCode: KEYS[k], modifiers };
  const text = { Enter: '\r', ' ': ' ' }[k];
  await cdp('Input.dispatchKeyEvent', { type: text ? 'keyDown' : 'rawKeyDown', ...base, ...(text ? { text } : {}) });
  await cdp('Input.dispatchKeyEvent', { type: 'keyUp', ...base });
};
const type = text => cdp('Input.insertText', { text });

// ---- Page helpers ----
const q = s => JSON.stringify(s);
const push = s => ev(`window.__EGUARD_SET_STATE(${JSON.stringify(s)})`);
const text = s => ev(`(document.querySelector(${q(s)})?.innerText || '').trim()`);
const has = async (s, t) => (await text(s)).includes(t);
const count = s => ev(`document.querySelectorAll(${q(s)}).length`);
const openAll = () => ev(`document.querySelectorAll('.tab:not([hidden]) details').forEach(d => { d.open = true; })`);
const sent = () => ev(`window.__sent.filter(m => m.type !== 'refresh')`);
const clearSent = () => ev(`void (window.__sent.length = 0)`);
// A real mouse click in the middle of the element, so covered or clipped controls fail.
const click = async s => {
  const p = await ev(`(() => { const e = [...document.querySelectorAll(${q(s)})].find(x => x.getClientRects().length); if (!e) return null; e.scrollIntoView({ block: 'center' }); const r = e.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`);
  if (!p) throw new Error('not visible: ' + s);
  for (const t of ['mousePressed', 'mouseReleased']) await cdp('Input.dispatchMouseEvent', { type: t, ...p, button: 'left', clickCount: 1 });
};
const clickSends = async (s, want, name) => { await clearSent(); await click(s); const got = (await sent()).at(-1); const good = got && Object.entries(want).every(([k, v]) => JSON.stringify(got[k]) === JSON.stringify(v)); ok(good, name || `click sends ${want.type}`, got || 'nothing sent'); return got; };
let bootScript;
const load = async (state, tab) => {
  if (bootScript) await cdp('Page.removeScriptToEvaluateOnNewDocument', { identifier: bootScript });
  bootScript = (await cdp('Page.addScriptToEvaluateOnNewDocument', { source: `window.__sent=[];window.ipc={postMessage:m=>window.__sent.push(JSON.parse(m))};${tab ? `window.__EGUARD_INITIAL_TAB=${q(tab)};` : ''}` })).identifier;
  await cdp('Page.navigate', { url: 'file://' + join(profile, 'manager.html') });
  for (let i = 0; i < 50 && !(await ev(`document.readyState === 'complete' && !!window.__EGUARD_SET_STATE`)); i++) await wait(40);
  if (state) await push(state);
};
writeFileSync(join(profile, 'manager.html'), html);
await cdp('Page.enable'); await cdp('Runtime.enable'); await size(1024, 680);

const answerConfirm = value => { confirmAnswer = value; };
const finish = async () => {
  console.log(`\n${passed} passed, ${failed} failed`);
  chrome.kill(); await wait(200);
  rmSync(profile, { recursive: true, force: true, maxRetries: 5 });
  process.exit(failed ? 1 : 0);
};

export { answerConfirm, cdp, clearSent, click, clickSends, count, dialogs, ev, finish, has, key, load, ok, openAll, pageErrors, push, q, sent, shot, size, text, type, wait };
