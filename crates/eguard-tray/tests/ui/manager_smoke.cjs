// Manual smoke test for src/manager.html (not run by cargo).
// Usage: NODE_PATH=<dir containing jsdom> node tests/ui/manager_smoke.cjs src/manager.html
const {JSDOM} = require('jsdom');
const fs=require('fs');
const html=fs.readFileSync(process.argv[2],'utf8');
const sent=[];
const dom=new JSDOM(html,{runScripts:'dangerously', beforeParse(w){ w.ipc={postMessage:m=>sent.push(JSON.parse(m))}; w.__EGUARD_INITIAL_TAB='settings'; w.confirm=()=>true; w.setInterval=()=>0; }});
const w=dom.window, d=w.document;
const prefs={version:1,clients:{ssh:{default:'auto',custom:[]},rdp:{default:'auto',custom:[]},vnc:{default:'auto',custom:[]},web:{default:'auto',custom:[]}},per_app:{},general:{autostart:false,toast:true,open_manager_on_start:false,log_level:'info'},favorite_app_ids:['b'],recent_launches:[],acknowledged_dlp_detection_unix:null};
const now=Math.floor(Date.now()/1000);
const state={status:'connected',status_label:'Connected',loaded_at_unix:now,errors:[],diagnostics:[],command_queue_depth:0,pending_requests:[],logs:[],device:{},dlp:{},dlp_acknowledged:false,
 bookmarks:[
  {app_id:'b',name:'Bravo',app_type:'ssh',protocol:'ssh',target_host:'b.corp',target_port:22,favorite:true,last_launched_at_unix:null,credentials:[{id:7,label:'root',username:'root'}],default_credential_id:7,denied:false,launcher:'auto',health_status:'up'},
  {app_id:'a',name:'Alpha',app_type:'rdp',protocol:'rdp',target_host:'a.corp',target_port:3389,favorite:false,last_launched_at_unix:now-5,credentials:[],default_credential_id:null,denied:true,policy_reason:'Outside business hours',launcher:'auto',health_status:'up'},
  {app_id:'c',name:'Charlie',app_type:'web',protocol:'web',target_host:'c.corp',favorite:false,last_launched_at_unix:null,credentials:[],denied:false,launcher:'auto',health_status:'up'}],
 sessions:[{session_id:'s1',app_id:'c',app_name:'Charlie',transport:'wireguard',status:'active',started_at:now-125,bytes_rx:2048,bytes_tx:10}],
 preferences:prefs,detected_clients:[{proto:'ssh',id:'putty',name:'PuTTY',path:'C:\\putty.exe'}],connection_test:{running:false,controller_ok:true,gateway_ok:false,dns_ok:null,details:[{name:'Gateway',ok:false,detail:'no handshake'}],finished_at_unix:now,duration_ms:120},last_action:{kind:'save_preferences',ok:false,message:'bad path',at_unix:now}};
const ok=(c,m)=>{ if(!c){ console.error('FAIL',m); process.exitCode=1;} else console.log('ok',m); };
w.__EGUARD_SET_STATE(JSON.parse(JSON.stringify(state)));
ok(d.getElementById('settings').classList.contains('active'),'initial tab settings');
ok(d.getElementById('banner').textContent.includes('bad path'),'error banner');
const groups=[...d.querySelectorAll('.group-title')].map(x=>x.textContent);
ok(JSON.stringify(groups)==='["Favorites","Recent","All applications"]', 'groups '+groups);
ok(d.querySelector('.app-list-item[data-appid="a"]').classList.contains('denied'),'denied muted');
ok(d.querySelector('.app-list-item[data-appid="a"]').title==='Outside business hours','deny tooltip');
// filter
w.setSearch('a.corp'); ok(d.querySelectorAll('.app-list-item').length===1,'search host');
w.setSearch(''); w.setChip('web'); ok(d.querySelectorAll('.app-list-item').length===1,'chip web'); w.setChip('all');
// favorite
w.toggleFavorite({stopPropagation(){}}, 'c'); ok(sent.at(-1).type==='set_favorite'&&sent.at(-1).favorite===true,'favorite ipc');
// denied detail
w.selectApp('a'); ok(d.querySelector('#appdetail button.primary').disabled,'connect disabled for denied');
// connect with
w.selectApp('b'); w.openConnectWith('b'); ok(!!d.getElementById('cwpanel'),'cw panel');
ok([...d.querySelectorAll('#cwCred option')].map(o=>o.value).join()==='7,0','cred options');
d.getElementById('cwRemember').checked=true; d.getElementById('cwRemember').dispatchEvent(new w.Event('change'));
w.eval('ui').cw.launcher='putty'; w.connectWith('b'); const m=sent.at(-1);
ok(m.type==='connect_with'&&m.launcher==='putty'&&m.credential_id===7&&m.remember===true,'connect_with ipc '+JSON.stringify(m));
// sessions
ok(/2m 0[56]s/.test(d.getElementById('sessionlist').textContent),'duration');
ok(d.getElementById('sessionlist').textContent.includes('2.0 KB'),'rx');
w.disconnectSession('s1'); ok(d.getElementById('sessionlist').textContent.includes('Disconnecting…'),'optimistic');
w.__EGUARD_SET_STATE(JSON.parse(JSON.stringify(Object.assign({},state,{sessions:[]})))); ok(w.eval('disconnecting.size')===0,'cleared on push');
// device
ok(d.getElementById('deviceinfo').textContent.includes('FAIL') && d.getElementById('deviceinfo').textContent.includes('UNKNOWN'),'conn test rows');
// settings
ok(!d.getElementById('settingsDirtyDot').textContent,'clean');
w.setDefaultClient('ssh','putty'); ok(d.getElementById('settingsDirtyDot').textContent.includes('●') && d.getElementById('settingsStatus').textContent==='Unsaved changes','dirty');
w.editClient('ssh',-1); w.pickDetected('0'); w.applyEdit();
ok(w.eval('ui').draft.clients.ssh.custom[0].id==='putty' && w.eval('ui').draft.clients.ssh.custom[0].path==='C:\\putty.exe','add custom via detect');
w.editClient('ssh',0); w.eval('ui').editing.name='Putty2'; w.applyEdit(); ok(w.eval('ui').draft.clients.ssh.custom[0].name==='Putty2','edit');
w.setGeneral('autostart',true); w.saveSettings(); const sp=sent.at(-1);
ok(sp.type==='save_preferences'&&sp.preferences.general.autostart&&sp.preferences.favorite_app_ids[0]==='b'&&sp.preferences.clients.ssh.default==='putty','save ipc');
// push saved state -> clean
const saved=JSON.parse(JSON.stringify(state)); saved.preferences=JSON.parse(JSON.stringify(sp.preferences)); w.__EGUARD_SET_STATE(saved);
ok(!d.getElementById('settingsDirtyDot').textContent,'clean after save');
w.removeClient('ssh',0); ok(w.eval('ui').draft.clients.ssh.custom.length===0,'remove'); w.resetSettings(); ok(w.eval('ui').draft.clients.ssh.custom.length===1,'reset');
// external change while clean adopts new prefs
const ext=JSON.parse(JSON.stringify(saved)); ext.preferences.general.log_level='debug'; w.__EGUARD_SET_STATE(ext); ok(w.eval('ui').draft.general.log_level==='debug','adopt external');
w.testClient('ssh','putty'); ok(sent.at(-1).type==='test_client','test client');
console.log('sent types', sent.map(x=>x.type).join(','));
