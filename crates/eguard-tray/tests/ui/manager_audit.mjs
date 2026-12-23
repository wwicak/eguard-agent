// Browser audit of src/manager.html: real key and mouse events, IPC, contrast, clipping.
// Usage: node tests/ui/manager_audit.mjs [screenshot dir]
import { answerConfirm, clearSent, click, clickSends, count, dialogs, ev, finish, has, key, load, ok, openAll, pageErrors, push, sent, shot, size, text, type, wait } from './manager_browser.mjs';
import { STATES, normal, RAW_ERROR } from './manager_fixtures.mjs';

// ---- 7, 8, 9, 12: tabs, landmarks, header, page states ----
for (const [tab, view] of [['applications'], ['sessions'], ['device'], ['settings'], ['diagnostic'], ['logs'], ['uninstall'], ['nonsense', 'applications']]) {
  await load(normal(), tab);
  ok(await ev(`[...document.querySelectorAll('.tab')].filter(x => !x.hidden).map(x => x.id).join()`) === (view || tab), `initial tab ${tab} opens ${view || tab}`);
}
await load(null);
ok(await has('#appdetail', 'Loading applications'), 'loading state before the first push');
await shot('state-loading');
await ev(`Date.now = (d => () => d() + 9000)(Date.now)`); await wait(1100);
ok(await has('#appdetail', 'did not load'), 'load failure is a different state with a next step');
await shot('state-load-failure');
await load(normal());
ok(await ev(`document.documentElement.lang === 'en' && document.title.length > 0 && document.querySelectorAll('h1').length === 1 && !!document.querySelector('main') && document.querySelectorAll('nav[aria-label]').length === 2`), 'lang, title, one h1, main and labelled navs');
ok(await ev(`[...document.querySelectorAll('.mainnav button')].map(b => b.innerText.replace(/ \\(.*/, '')).join()`) === 'Applications,Sessions,This device,Settings,Support', 'main navigation entries');
ok(await text('#agentStatus') === 'Agent running, 1 application open', 'header: agent state and open applications', await text('#agentStatus'));
ok(!/not connected|connected to/i.test(await text('body')), 'no server connection claim');
ok(await ev(`(() => { const i = document.querySelector('.top img'); return i.naturalWidth === 89 && i.width === 89 && i.height === 36 && i.alt === 'eGuard'; })()`), 'official logo at its native size');
await push(STATES.empty()); ok(await has('#appdetail', 'No applications yet'), 'no applications state'); await shot('state-empty');
ok(await text('#agentStatus') === 'Agent running, no applications open', 'healthy idle device header');
await push({ ...STATES.empty(), errors: ['Failed to load bookmarks: expected value'] }); ok(await has('#appdetail', 'could not be read'), 'unreadable list is not shown as empty');
await push(STATES.stopped()); ok(await has('#notices', 'agent is stopped'), 'agent stopped notice'); await shot('state-stopped');
await push(normal());
await click('#appSearch'); await type('zzz'); ok(await has('#appdetail', 'No application matches'), 'no filter match state'); await shot('state-no-match');
await click('[data-act=clearFilter]'); ok(await count('.app-row') === 5 && await ev(`document.activeElement.id`) === 'appSearch', 'clear filter restores the list');
await click('[data-chip=ssh]'); ok(await count('.app-row') === 1, 'type filter'); await click('[data-chip=all]');

// ---- 1: pushes and ticks keep focus, caret, selection, scroll, disclosure ----
await click('#appSearch'); await type('lab'); await ev(`document.getElementById('appSearch').setSelectionRange(1, 2)`);
const later = n => { const s = normal(); s.loaded_at_unix += n; s.sessions[0].bytes_rx += n * 1000; return s; };
await push(later(3)); await wait(1100);
ok(await ev(`(e => e.id === 'appSearch' && e.value === 'lab' && e.selectionStart === 1 && e.selectionEnd === 2)(document.activeElement)`), 'focus, value and caret survive push and tick');
await ev(`(() => { const e = document.getElementById('appSearch'); e.value = ''; e.dispatchEvent(new Event('input', { bubbles: true })); })()`);
await click('.app-row[data-app=finance]'); await click('#appdetail summary');
await ev(`(() => { const r = document.createRange(); r.selectNodeContents(document.querySelector('#appdetail h2')); const g = getSelection(); g.removeAllRanges(); g.addRange(r); window.__node = document.querySelector('#appdetail h2'); })()`);
const before = await text('#appdetail .facts');
await push(later(6)); await wait(2100);
ok(await ev(`getSelection().toString()`) === 'Finance portal', 'text selection survives');
ok(await ev(`document.querySelector('#appdetail details').open`), 'open details survive');
ok(await ev(`window.__node.isConnected`), 'nodes are updated, not rebuilt');
ok(before !== await text('#appdetail .facts'), 'duration and traffic update in place');
await size(600, 340); await ev(`showTab('device')`); await openAll(); await ev(`scrollTo(0, 200)`); await push(later(9)); ok(await ev(`Math.round(scrollY)`) === 200, 'scroll position survives'); await size(1024, 680);

// ---- 2, 11: keyboard ----
await load(normal());
const order = [];
for (let i = 0; i < 30; i++) { await key('Tab'); order.push(await ev(`(e => ({ app: e.dataset.app || '', cls: e.className, act: e.dataset.act || e.id, ring: getComputedStyle(e).outlineStyle !== 'none' && parseFloat(getComputedStyle(e).outlineWidth) >= 2, body: e === document.body }))(document.activeElement)`)); }
const reached = order.filter(x => !x.body);
ok(reached.every(x => x.ring), 'every tab stop shows a focus ring', reached.filter(x => !x.ring));
ok(['win-ad', 'lab-ssh', 'finance', 'hr', 'vnc-1'].every(a => reached.some(x => x.app === a && x.cls === 'app-row') && reached.some(x => x.app === a && x.cls === 'star')), 'each app has a row button and a separate favorite button');
await ev(`document.querySelector('.app-row').focus()`); await key('ArrowDown'); await key('Enter');
ok(await text('#appdetail h2') === 'Lab Linux server', 'ArrowDown and Enter select an application', await text('#appdetail h2'));
await key('End'); ok(await ev(`document.activeElement.dataset.app`) === 'vnc-1', 'End goes to the last application');
await ev(`document.querySelector('.star[data-app=hr]').focus()`); await clearSent(); await key(' ');
ok(JSON.stringify(await sent()) === JSON.stringify([{ type: 'set_favorite', app_id: 'hr', favorite: true }]), 'Space on the star sends set_favorite', await sent());
ok(await ev(`document.activeElement.dataset.app === 'hr' && document.activeElement.className === 'star'`), 'focus stays on the star when its row moves group');
await push(STATES.denied());
const rowBg = s => ev(`getComputedStyle(document.querySelector('.app-row[data-app=${s}]').parentElement).backgroundColor`);
ok(await rowBg('hr') === await rowBg('finance') && await rowBg('vnc-1') === await rowBg('finance'), 'row background does not carry state');

// ---- 4, 6, 7, 10, 13 to 16: views and actions ----
await load(normal());
await ev(`void (window.__sent.length = 0)`); await click('.top [data-act=refresh]');
ok(await ev(`window.__sent.some(m => m.type === 'refresh')`), 'Refresh sends refresh');
for (const [view, label] of [['sessions', 'Sessions'], ['device', 'This device'], ['settings', 'Settings'], ['support', 'Support'], ['applications', 'Applications']]) {
  await click(`.mainnav [data-view=${view}]`);
  ok(await ev(`document.querySelector('.mainnav [aria-current=page]').innerText.startsWith('${label}')`), `navigation opens ${label}`);
}
await shot('applications');
await click('.app-row[data-app=lab-ssh]');
await clickSends('#appdetail [data-act=connect]', { type: 'open_app', app_id: 'lab-ssh' });
ok(await has('#appdetail', 'Opening'), 'Connect shows Opening');
await shot('state-opening');
await load(normal());
ok(!(await ev(`document.activeElement.id`)), 'nothing focused after load');
ok(await has('#appdetail', 'Auto: Remote Desktop'), 'detail names the client Auto resolves to');
await click('#cwOpen');
ok(await ev(`document.activeElement.id`) === 'cwLauncher', 'Connect with moves focus into its form');
await shot('connect-with');
await key('Escape'); ok(await count('#cwpanel') === 0 && await ev(`document.activeElement.id`) === 'cwOpen', 'Escape closes the form and returns focus');
await click('#cwOpen');
const pick = (id, value) => ev(`(e => { e.value = ${JSON.stringify(value)}; e.dispatchEvent(new Event('change', { bubbles: true })); })(document.getElementById('${id}'))`);
await pick('cwLauncher', 'mstsc'); await pick('cwCred', '5'); await click('#cwRemember');
await push(normal());
ok(await ev(`cwLauncher.value + cwCred.value + cwRemember.checked`) === 'mstsc5true', 'the form keeps its values across a push');
await clickSends('#cwpanel [data-act=connectWith]', { type: 'connect_with', app_id: 'win-ad', launcher: 'mstsc', credential_id: 5, remember: true });

await load(STATES.failed()); await click('.app-row[data-app=lab-ssh]');
ok(await has('#appdetail .problem', 'could not reach the eGuard server') && await has('#appdetail .problem', 'then retry'), 'failure says what happened and what to do');
ok(await ev(`document.body.innerText.split(${JSON.stringify(RAW_ERROR)}).length - 1`) === 0, 'raw error hidden while Technical details is closed');
await shot('state-failed');
await click('#appdetail summary');
ok(await ev(`document.body.innerText.split(${JSON.stringify(RAW_ERROR)}).length - 1`) === 1, 'raw error shown once when opened');
ok(await ev(`document.querySelectorAll('#appdetail .primary').length === 1 && document.querySelector('#appdetail .primary').innerText === 'Retry'`), 'Retry is the only primary action');
await ev(`Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async t => { window.__copied = t; } } })`);
await click('[data-act=copyError]'); await wait(50);
ok(await ev(`window.__copied`) === RAW_ERROR && /copied/i.test(await text('#appdetail details')), 'copy error reports success');
await ev(`Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async () => { throw new Error('no'); } } }); document.execCommand = () => false`);
await click('[data-act=copyError]'); await wait(50);
ok(/copy failed/i.test(await text('#appdetail details')), 'copy error reports failure', await text('#appdetail details'));
await clickSends('#appdetail [data-act=retry]', { type: 'retry_app', app_id: 'lab-ssh' });
await load(STATES.denied()); await click('.app-row[data-app=hr]');
ok(await has('#appdetail', 'Outside business hours') && await count('#appdetail .primary') === 0, 'denied: reason, and no Connect'); await shot('state-denied');
await load(STATES.waiting()); await click('.app-row[data-app=lab-ssh]');
ok(await has('#appdetail', 'has to approve'), 'waiting for approval state'); await shot('state-waiting');

await load(normal(), 'sessions'); await shot('sessions');
ok(await has('#sessionlist', 'Secure tunnel (WireGuard)') && await has('#sessionlist', 'Received') && !(await has('#sessionlist', '5a6ccd9f')), 'plain session facts, session id hidden');
await clickSends('#sessionlist [data-act=disconnect]', { type: 'disconnect', session_id: normal().sessions[0].session_id });
ok(await has('#sessionlist', 'Disconnecting…'), 'Disconnect shows progress');
const two = normal(); two.sessions.push({ ...two.sessions[0], session_id: 's2', app_id: 'hr', app_name: 'HR portal' });
await load(two, 'sessions'); answerConfirm(false); await clearSent(); await click('[data-act=disconnectAll]'); await wait(80);
ok((await sent()).length === 0 && dialogs.length === 1, 'Disconnect all can be cancelled'); answerConfirm(true);
await click('[data-act=disconnectAll]'); await wait(80); ok((await sent()).at(-1)?.type === 'disconnect_all', 'Disconnect all sends disconnect_all');
await load(STATES.empty(), 'sessions'); ok(await has('#sessionlist', 'No open sessions'), 'no sessions state'); await shot('sessions-empty');

const dev = normal(); dev.dlp = { ...dev.dlp, last_detection_unix: 1700000000, last_rule_id: 'sample-rule' };
await load(dev, 'device'); await shot('device');
await clickSends('[data-act=acknowledgeDlp]', { type: 'acknowledge_dlp', detected_at_unix: 1700000000 });
await clickSends('[data-act=testConnection]', { type: 'test_connection' });
await clickSends('#deviceinfo [data-act=exportLogs]', { type: 'export_logs' });
ok(await ev(`(t => t.indexOf('health checks') < t.indexOf('Identity') && !t.includes('sample-agent'))(deviceinfo.innerText)`), 'health first, identity after, technical details closed');
await push({ ...dev, last_action: { kind: 'export_logs', ok: false, message: 'Export failed: disk full', at_unix: Math.floor(Date.now() / 1000) }, connection_test: { running: false, controller_ok: true, gateway_ok: false, dns_ok: null, details: [{ name: 'Gateway', ok: false, detail: 'timed out' }], finished_at_unix: 1700000000, duration_ms: 50 } });
ok(await has('#deviceinfo', 'Failed') && await has('#deviceinfo', 'timed out') && await has('#deviceinfo', 'Not known') && await has('#deviceinfo', 'disk full'), 'test results and export failure are shown'); await shot('device-test-result');
await load(STATES.stopped(), 'device'); ok(await has('#deviceinfo', '1 of 2 health checks needs attention') && await has('#deviceinfo', 'Restart this computer'), 'failed health check says what to do'); await shot('device-attention');

const viaServer = normal(); viaServer.bookmarks[0].server_session = true;
await load(viaServer);
ok(await has('#appdetail', 'Web browser, through the eGuard server') && !(await has('#appdetail', 'Remote Desktop')), 'a server session is not described as a local client');
await click('[data-act=openWith]'); ok(await ev(`document.activeElement.id === 'cwCred' && !document.getElementById('cwLauncher')`), 'a server session offers accounts, not clients'); await shot('server-session');
await clickSends('[data-act=connectWith]', { type: 'connect_with', app_id: 'win-ad', launcher: 'default' });
viaServer.bookmarks[0].protocol = 'ssh'; await load(viaServer);
ok(await has('#appdetail', 'SSH client, through the eGuard server') && !(await has('#appdetail', 'Web browser')), 'a recorded SSH session names the SSH client');
await load(viaServer);
ok(await ev(`[...document.querySelectorAll('.app-row .badge')].every(b => b.offsetHeight < 26)`), 'badges keep their height beside a wrapped name');

await load(normal(), 'settings'); await shot('settings');
ok(await has('.proto[data-key=ssh]', 'Opens with PuTTY') && await has('.proto[data-key=vnc]', 'Not found'), 'summary shows what Auto resolves to');
ok(await has('.proto[data-key=ssh]', 'private key open in OpenSSH') && !(await has('.proto[data-key=rdp]', 'private key')), 'the private key exception to Auto is stated');
await clickSends('[data-act=detectClients]', { type: 'detect_clients' });
await click('.proto[data-key=ssh] summary'); await click('.proto[data-key=rdp] summary');
await clickSends('.proto[data-key=ssh] [data-act=testClient]', { type: 'test_client', proto: 'ssh', launcher: 'auto' });
await clickSends('[data-act=browse][data-client=putty]', { type: 'browse_executable', proto: 'ssh', client: 'putty' });
await click('[data-act=useDetected][data-client=putty]'); ok((await ev(`document.getElementById('p-putty').value`)).endsWith('putty.exe'), 'Use detected fills the path');
ok(await text('#settingsStatus') === 'Unsaved changes', 'unsaved marker'); await shot('settings-open');
await click('#settingsReset'); ok(await text('#settingsStatus') === 'All changes saved', 'Reset drops changes');
await click('.proto[data-key=ssh] [data-act=editClient]');
await click('[data-act=applyEdit]'); ok(await has('#clientForm', 'Enter a name'), 'custom client form validates');
await click('#e-name'); await type('My client'); await click('#e-path'); await type('C:\\x.exe');
const typing = normal(); typing.browse_result = { proto: 'ssh', client: 'custom-edit', path: 'C:\\picked.exe', at_unix: Math.floor(Date.now() / 1000) + 1 };
await push(typing); ok(await ev(`document.getElementById('e-path').value`) === 'C:\\picked.exe' && await ev(`document.getElementById('e-name').value`) === 'My client', 'browse result fills the form without losing the name');
await click('[data-act=applyEdit]'); ok(await has('.proto[data-key=ssh]', 'My client'), 'custom client added');
await pick('def-ssh', 'openssh'); await click('#g-autostart');
const save = await clickSends('#settingsSave', { type: 'save_preferences' });
ok(save.preferences.clients.ssh.default === 'openssh' && save.preferences.clients.ssh.custom[0].path === 'C:\\picked.exe' && save.preferences.general.autostart === false && save.preferences.favorite_app_ids[0] === 'win-ad', 'Save sends the edits and keeps the rest');
await push({ ...normal(), last_action: { kind: 'save_preferences', ok: false, message: 'disk full', at_unix: Math.floor(Date.now() / 1000) } });
ok(await has('#settingsStatus', 'Not saved: disk full'), 'failed save is shown and keeps the edits'); await shot('settings-save-failed');
const saved = { ...normal(), preferences: save.preferences };
await push(saved); ok(await text('#settingsStatus') === 'All changes saved', 'clean after the save arrives');
await clickSends('.proto[data-key=ssh] .list [data-act=testClient]', { type: 'test_client', proto: 'ssh', launcher: 'custom:my-client' });
await click('.proto[data-key=ssh] .list [data-act=editClient]'); ok(await ev(`document.getElementById('e-name').value`) === 'My client', 'Edit opens the client');
await click('[data-act=cancelEdit]'); await click('[data-act=removeClient]'); await wait(80); ok(!(await has('.proto[data-key=ssh]', 'My client')), 'Remove drops the client');
await click('#settingsReset');
const outside = structuredClone(saved); outside.preferences.general.log_level = 'debug'; await push(outside);
ok(await ev(`document.getElementById('g-log').value`) === 'debug', 'saved changes from elsewhere are taken over');

const bad = { ...STATES.failed(), errors: ['Failed to load sessions: sample'] };
await load(bad, 'diagnostic'); ok(await has('#diag', 'Commands waiting') && await has('#diag', 'Failed to load sessions') && await has('#diag', 'launch_failed'), 'diagnostics lists queue, problems and requests'); await shot('diagnostics');
await load(normal(), 'logs'); await shot('logs');
await click('[data-act=pauseLogs]');
const moved = normal(); moved.logs[0].content = 'NEW LINE\n'; await push(moved); await wait(1100);
ok(!(await has('#logbox', 'NEW LINE')) && await has('#logTools', 'Paused'), 'pause freezes logs against pushes'); await shot('logs-paused');
await click('[data-act=pauseLogs]'); ok(await has('#logbox', 'NEW LINE'), 'Resume shows current logs');
await ev(`Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async t => { window.__copied = t; } } })`);
await click('[data-act=copyLogs]'); await wait(50); ok((await ev(`window.__copied`)).includes('NEW LINE') && /copied/i.test(await text('#logTools')), 'Copy logs reports success');

await load(normal(), 'uninstall'); await shot('uninstall');
await clearSent(); await click('#uninstallButton'); ok((await sent()).length === 0 && await has('#uninstallMessage', 'Enter the one-time'), 'empty token is refused');
await click('#uninstallToken'); await type('sample-token'); answerConfirm(false); await click('#uninstallButton'); await wait(80);
ok((await sent()).length === 0, 'uninstall can be cancelled'); answerConfirm(true);
await clickSends('#uninstallButton', { type: 'uninstall_with_token', token: 'sample-token' });
ok(await ev(`uninstallToken.value`) === '' && await ev(`uninstallButton.getAttribute('aria-disabled')`) === 'true', 'token cleared and button held');
await push({ ...normal(), uninstall_status: { running: false, ok: false, message: 'Token rejected', at_unix: 1 } }); ok(await has('#uninstallMessage', 'Token rejected'), 'uninstall failure shown'); await shot('uninstall-failed');

// Remaining controls: notice bar, Support navigation, Cancel, Back, detected clients, typed paths.
const refused = { ...normal(), last_action: { kind: 'set_favorite', ok: false, message: 'sample raw text', at_unix: 5 } };
await load(refused);
ok(await has('#notices', 'favorite was not saved') && !(await has('#notices', 'sample raw text')), 'failed action has a plain notice'); await shot('state-action-failed');
await ev(`Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async t => { window.__copied = t; } } })`);
await click('#notices summary'); await click('[data-act=copyNotice]'); await wait(50); ok(await ev(`window.__copied`) === 'sample raw text', 'notice details can be copied');
await click('[data-act=dismiss]'); await push(refused); ok(await text('#notices') === '', 'a dismissed notice stays away');
await push({ ...normal(), status: 'stale', status_label: 'Agent running, data is 6 min old' }); ok(await has('#agentStatus', '6 min old') && await has('#notices', 'out of date'), 'old data is stated'); await shot('state-stale');
await click('.mainnav [data-view=support]');
for (const view of ['logs', 'uninstall', 'diagnostic']) { await click(`#supportNav [data-view=${view}]`); ok(await ev(`!document.getElementById('${view}').hidden && document.querySelector('#supportNav [aria-current=page]').dataset.view === '${view}'`), `Support opens ${view}`); }
await click('.mainnav [data-view=applications]'); await click('#cwOpen'); await click('[data-act=closeWith]'); ok(await count('#cwpanel') === 0, 'Cancel closes Connect with');
await click('.star[data-app=win-ad]'); ok(await ev(`document.querySelector('.star[data-app=win-ad]').getAttribute('aria-pressed')`) === 'false', 'mouse click removes a favorite');
await size(600, 500); await click('.app-row[data-app=finance]'); ok(await ev(`!document.querySelector('.app-row').getClientRects().length && document.activeElement.innerText`) === 'Finance portal', 'narrow window: details replace the list and take focus');
await click('[data-act=backToList]'); ok(await ev(`document.activeElement.dataset.app`) === 'finance', 'Back returns to the same row'); await size(1024, 680);
await load(normal(), 'settings'); await click('.proto[data-key=ssh] summary');
await click('#p-openssh'); await type('C:\\ssh.exe'); ok(await has('.proto[data-key=ssh]', 'Save to check this choice'), 'an unsaved path makes no claim about the result');
await click('.proto[data-key=ssh] [data-act=editClient]'); await pick('e-detected', '0'); ok((await ev(`document.getElementById('e-path').value`)).endsWith('putty.exe'), 'a detected program fills the form');
await key('Escape'); ok(await count('#clientForm') === 0, 'Escape closes the client form');

// The live region speaks about changes, not about every push.
await load(normal()); const spoken = () => ev(`document.querySelector('[aria-live=polite]').textContent`);
const quiet = await spoken(); await push(normal()); await push(normal()); ok(await spoken() === quiet, 'unchanged pushes are silent');
await push(STATES.failed()); await wait(120); ok((await spoken()).includes('Lab Linux server'), 'a new failure is announced', await spoken());

// ---- 3, 5: contrast and clipping ----
const contrast = () => ev(`(() => {
  const rgb = c => { const m = c.match(/[\\d.]+/g).map(Number); return m.length > 3 ? m : [...m, 1]; };
  const lum = c => c.slice(0, 3).map(v => (v /= 255) <= .03928 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4).reduce((a, v, i) => a + v * [.2126, .7152, .0722][i], 0);
  const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + .05) / (y + .05); };
  const bg = e => { for (; e; e = e.parentElement) { const c = rgb(getComputedStyle(e).backgroundColor); if (c[3] > 0) return c; } return [255, 255, 255, 1]; };
  const bad = [], seen = e => e.getClientRects().length && getComputedStyle(e).visibility === 'visible';
  for (const e of document.body.querySelectorAll('*')) {
    if (!seen(e)) continue; const s = getComputedStyle(e);
    if (Number(s.opacity) < 1) bad.push('opacity ' + e.className);
    if ([...e.childNodes].some(n => n.nodeType === 3 && n.data.trim())) { const r = ratio(rgb(s.color), bg(e)); if (r < (e.classList.contains('star') ? 3 : 4.5)) bad.push(r.toFixed(2) + ' text ' + e.innerText.slice(0, 30)); }
    if (e.placeholder && !e.value) { const r = ratio(rgb(getComputedStyle(e, '::placeholder').color), bg(e)); if (r < 4.5) bad.push(r.toFixed(2) + ' placeholder ' + e.id); }
    if (e.matches('input:not([type=checkbox]),select')) { const r = ratio(rgb(s.borderTopColor), bg(e.parentElement)); if (r < 3) bad.push(r.toFixed(2) + ' border ' + e.id); }
    if (e.matches('button') && parseFloat(s.borderTopWidth) > 0 && rgb(s.borderTopColor)[3] > 0) { const r = Math.max(ratio(rgb(s.borderTopColor), bg(e.parentElement)), ratio(bg(e), bg(e.parentElement))); if (r < 3) bad.push(r.toFixed(2) + ' button border ' + e.innerText); }
    if (e.matches('input,select') && !e.labels.length && !e.getAttribute('aria-label')) bad.push('no label ' + e.id);
  }
  return bad; })()`);
const clipped = () => ev(`(() => { const bad = [], w = document.documentElement.clientWidth;
  if (document.documentElement.scrollWidth > w) bad.push('page scrolls sideways ' + document.documentElement.scrollWidth);
  for (const e of document.querySelectorAll('button,input,select,summary,a')) { if (!e.getClientRects().length) continue;
    e.scrollIntoView({ block: 'center', inline: 'nearest' }); const r = e.getBoundingClientRect(), x = r.x + r.width / 2, y = r.y + r.height / 2, hit = document.elementFromPoint(x, y);
    if (r.left < -.5 || r.right > w + .5 || !hit || !e.contains(hit)) bad.push((e.innerText || e.id).slice(0, 30)); }
  return bad; })()`);
// Text cut off by its own box, or drawn over other text.
const collisions = () => ev(`(() => { const bad = [], items = [];
  for (const e of document.body.querySelectorAll('*')) { if (!e.getClientRects().length || e.closest('.sr-only,pre')) continue; const s = getComputedStyle(e);
    if (s.overflowX === 'hidden' && e !== document.body && e.scrollWidth > e.clientWidth + 1) bad.push('cut: ' + e.innerText.slice(0, 40));
    for (const n of e.childNodes) if (n.nodeType === 3 && n.data.trim()) { const r = document.createRange(); r.selectNodeContents(n); for (const b of r.getClientRects()) items.push([b, n, e.closest('.tab,header,nav,.savebar')]); } }
  for (let i = 0; i < items.length; i++) for (let j = i + 1; j < items.length; j++) { const [a, m, p] = items[i], [b, n, o] = items[j]; if (m === n || p !== o) continue;
    if (Math.min(a.right, b.right) - Math.max(a.left, b.left) > 2 && Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 4) bad.push('over: ' + m.data.slice(0, 25) + ' / ' + n.data.slice(0, 25)); }
  return bad; })()`);
for (const [w, h, zoom] of [[1024, 680, 1], [600, 500, 1], [1024, 680, 2]]) {
  await size(w, h, zoom);
  for (const view of ['applications', 'sessions', 'device', 'settings', 'diagnostic', 'logs', 'uninstall']) {
    const at = `${w}x${h}@${zoom} ${view}`;
    for (const [name, state] of Object.entries(STATES)) {
      if (view === 'applications' ? false : !['normal', 'stopped', 'loading'].includes(name)) continue;
      await load(state(), view);
      if (view === 'applications' && ['normal', 'failed', 'denied', 'waiting'].includes(name)) {
        const list = await clipped(); ok(!list.length, `${at} ${name}: list reachable`, list);
        await click(`.app-row[data-app=${name === 'denied' ? 'hr' : 'lab-ssh'}]`);
        if (name !== 'denied') await click('#cwOpen');
      }
      // Colours are measured after the hover and state transitions have ended.
      await openAll(); await wait(300);
      const low = await contrast(), cut = await clipped();
      ok(!low.length, `${at} ${name}: contrast and labels`, low); ok(!cut.length, `${at} ${name}: every control reachable, no sideways scroll`, cut);
      const hits = await collisions(); ok(!hits.length, `${at} ${name}: no cut or overlapping text`, hits);
      ok(!(await ev(`document.body.innerText`)).includes('\u2014'), `${at} ${name}: no em dash`);
      if (name === 'normal' || view === 'applications') { await ev(`document.querySelectorAll('*').forEach(e => { e.scrollTop = 0; })`); await shot(`size-${w}x${h}-z${zoom}-${view}-${name}`); }
    }
  }
}
await size(1024, 680);

ok(pageErrors.length === 0, 'no JavaScript errors', pageErrors);
await finish();
