// Quick smoke test for src/manager.html without a browser (not run by cargo).
// The full check is manager_audit.mjs.
// Usage: NODE_PATH=<dir containing jsdom> node tests/ui/manager_smoke.cjs src/manager.html
const {JSDOM} = require('jsdom');
const fs = require('fs');
const html = fs.readFileSync(process.argv[2], 'utf8');
const sent = [];
const dom = new JSDOM(html, {runScripts:'dangerously', beforeParse(w){
  w.ipc = {postMessage:m => sent.push(JSON.parse(m))}; w.__EGUARD_INITIAL_TAB = 'settings'; w.confirm = () => true; w.setInterval = () => 0;
}});
const w = dom.window, d = w.document;
const ok = (c, m) => { if(!c){ console.error('FAIL', m); process.exitCode = 1; } else console.log('ok', m); };
const clone = v => JSON.parse(JSON.stringify(v));
const push = s => w.__EGUARD_SET_STATE(clone(s));
const q = s => d.querySelector(s), text = s => q(s).textContent;
const click = s => q(s).click();
const enter = (s, value, event) => { const e = q(s); if(e.type === 'checkbox') e.checked = value; else e.value = value; e.dispatchEvent(new w.Event(event || 'change', {bubbles:true})); };
const last = () => sent.filter(m => m.type !== 'refresh').at(-1);

const now = Math.floor(Date.now() / 1000), client = () => ({default:'auto', custom:[], paths:{}});
const state = {
  status:'running', status_label:'Agent running', loaded_at_unix:now, errors:['Failed to load sessions: bad path'], diagnostics:[], command_queue_depth:0, pending_requests:[], launch_failures:[], logs:[], device:{}, dlp:{}, dlp_acknowledged:false, client_resolution:[],
  bookmarks:[
    {app_id:'b', name:'Bravo', app_type:'ssh', protocol:'ssh', target_host:'b.corp', target_port:22, favorite:true, credentials:[{id:7, label:'root', username:'root'}], default_credential_id:7, denied:false, launcher:'auto', health_status:'up'},
    {app_id:'a', name:'Alpha', app_type:'rdp', protocol:'rdp', target_host:'a.corp', target_port:3389, favorite:false, last_launched_at_unix:now - 5, credentials:[], denied:true, policy_reason:'Outside business hours', launcher:'auto', health_status:'up'},
    {app_id:'c', name:'Charlie', app_type:'web', protocol:'web', target_host:'c.corp', favorite:false, credentials:[], denied:false, launcher:'auto', health_status:'up'}],
  sessions:[{session_id:'s1', app_id:'c', app_name:'Charlie', transport:'wireguard', status:'active', started_at:now - 125, bytes_rx:2048, bytes_tx:10}],
  preferences:{version:1, clients:{ssh:client(), rdp:client(), vnc:client(), web:client()}, per_app:{}, general:{autostart:false, toast:true, open_manager_on_start:false, log_level:'info'}, favorite_app_ids:['b'], recent_launches:[]},
  detected_clients:[{proto:'ssh', id:'putty', name:'PuTTY', path:'C:\\putty.exe'}],
  connection_test:{running:false, controller_ok:true, gateway_ok:false, dns_ok:null, details:[{name:'Gateway', ok:false, detail:'timed out'}], finished_at_unix:now, duration_ms:40},
};
push(state);
ok(!q('#settings').hidden && q('#applications').hidden, 'initial tab settings');

// Settings
ok(text('#settingsStatus') === 'All changes saved', 'clean');
enter('#def-ssh', 'putty'); ok(text('#settingsStatus') === 'Unsaved changes', 'dirty');
click('[data-act=editClient][data-proto=ssh][data-idx="-1"]'); enter('#e-detected', '0'); click('[data-act=applyEdit]');
ok(text('.proto[data-key=ssh] .list').includes('C:\\putty.exe'), 'add custom via detect');
click('.proto[data-key=ssh] .list [data-act=editClient]'); enter('#e-name', 'Putty2', 'input'); click('[data-act=applyEdit]');
ok(text('.proto[data-key=ssh] .list').includes('Putty2'), 'edit');
enter('#g-autostart', true); click('#settingsSave'); const sp = last();
ok(sp.type === 'save_preferences' && sp.preferences.general.autostart && sp.preferences.favorite_app_ids[0] === 'b' && sp.preferences.clients.ssh.default === 'putty', 'save ipc');
const saved = Object.assign(clone(state), {preferences:sp.preferences}); push(saved);
ok(text('#settingsStatus') === 'All changes saved', 'clean after save');
click('.proto[data-key=ssh] [data-act=testClient]'); ok(last().type === 'test_client', 'test client');
click('[data-act=removeClient]'); ok(!q('.proto[data-key=ssh] .list'), 'remove');
click('#settingsReset'); ok(!!q('.proto[data-key=ssh] .list'), 'reset');
const ext = clone(saved); ext.preferences.general.log_level = 'debug'; push(ext); ok(q('#g-log').value === 'debug', 'adopt external');

// Applications
click('.mainnav [data-view=applications]'); push(state);
const groups = [...d.querySelectorAll('#apps h2')].map(x => x.textContent).join();
ok(groups === 'Favorites,Recent,Other applications', 'groups ' + groups);
enter('#appSearch', 'a.corp', 'input'); ok(d.querySelectorAll('.app-row').length === 1, 'search host');
enter('#appSearch', '', 'input'); click('[data-chip=web]'); ok(d.querySelectorAll('.app-row').length === 1, 'chip web'); click('[data-chip=all]');
click('.star[data-app=c]'); ok(last().type === 'set_favorite' && last().favorite === true, 'favorite ipc'); push(state);
click('.app-row[data-app=a]');
ok(text('.app-row[data-app=a]').includes('No access') && text('#appdetail').includes('Outside business hours') && !q('#appdetail [data-act=connect]'), 'denied: badge, reason, no connect');
click('.app-row[data-app=b]'); click('#cwOpen');
ok([...d.querySelectorAll('#cwCred option')].map(o => o.value).join() === '7,0', 'cred options');
enter('#cwRemember', true); enter('#cwLauncher', 'putty'); click('[data-act=connectWith]'); const m = last();
ok(m.type === 'connect_with' && m.launcher === 'putty' && m.credential_id === 7 && m.remember === true, 'connect_with ipc');

// Sessions, device, problems
click('.mainnav [data-view=sessions]');
ok(/2m 0[56]s/.test(text('#sessionlist')) && text('#sessionlist').includes('2.0 KB'), 'duration and received');
click('[data-act=disconnect]'); ok(text('#sessionlist').includes('Disconnecting…') && last().type === 'disconnect', 'optimistic');
push(Object.assign(clone(state), {sessions:[]})); push(state); ok(!text('#sessionlist').includes('Disconnecting…'), 'cleared on push');
click('.mainnav [data-view=device]'); ok(text('#deviceinfo').includes('Failed') && text('#deviceinfo').includes('Not known'), 'connection test rows');
w.eval("showTab('diagnostic')"); ok(text('#diag').includes('bad path'), 'state problems listed');
console.log('sent types', sent.map(x => x.type).join(','));
