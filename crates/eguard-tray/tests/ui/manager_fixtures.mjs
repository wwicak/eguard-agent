// Sample UiState values shared by the browser audit and the owner preview.
const now = Math.floor(Date.now() / 1000);

const app = (app_id, name, app_type, target_host, target_port, extra = {}) => ({
  app_id, name, app_type, protocol: app_type === 'http' ? 'web' : app_type, target_host, target_port,
  favorite: false, last_launched_at_unix: null, credentials: [], default_credential_id: null,
  denied: false, policy_reason: null, launcher: 'auto', health_status: 'up', description: '', ...extra,
});

export const RAW_ERROR = 'send ztna request_tunnel: error sending request for url (https://192.0.2.10/api)';

export function normal() {
  const option = (launcher, client, path, found = true) => ({ launcher, client, path, found });
  const putty = 'C:\\Program Files\\PuTTY\\putty.exe', ssh = 'C:\\Windows\\System32\\OpenSSH\\ssh.exe', mstsc = 'C:\\Windows\\System32\\mstsc.exe';
  return {
    status: 'running', status_label: 'Agent running', loaded_at_unix: now, degraded: false, errors: [], command_queue_depth: 0,
    bookmarks: [
      app('win-ad', 'Windows AD', 'rdp', '192.0.2.25', 3389, { favorite: true, credentials: [{ id: 2, label: 'AD admin', username: 'adm' }, { id: 5, label: 'Helpdesk', username: 'help' }], default_credential_id: 2, description: 'Directory server' }),
      app('lab-ssh', 'Lab Linux server', 'ssh', '192.0.2.83', 22, { last_launched_at_unix: now - 60 }),
      app('finance', 'Finance portal', 'http', '198.51.100.10', 80),
      app('hr', 'HR portal', 'http', '198.51.100.11', 80),
      app('vnc-1', 'Meeting room screen', 'vnc', '198.51.100.12', 5900, { health_status: 'down' }),
    ],
    sessions: [
      { session_id: '5a6ccd9f753740641958a4b80dcc1aa8', app_id: 'finance', app_name: 'Finance portal', transport: 'wireguard', status: 'active', started_at: now - 125, bytes_rx: 20480, bytes_tx: 1024 },
    ],
    pending_requests: [], launch_failures: [],
    preferences: {
      version: 1,
      clients: Object.fromEntries(['ssh', 'rdp', 'vnc', 'web'].map(p => [p, { default: 'auto', custom: [], paths: {} }])),
      per_app: {}, general: { autostart: true, toast: true, open_manager_on_start: false, log_level: 'info' },
      favorite_app_ids: ['win-ad'], recent_launches: [], acknowledged_dlp_detection_unix: null,
    },
    client_resolution: [
      { proto: 'ssh', launcher: 'auto', options: [option('auto', 'putty', putty), option('putty', 'putty', putty), option('openssh', 'openssh', ssh), option('html5', 'html5', null)] },
      { proto: 'rdp', launcher: 'auto', options: [option('auto', 'mstsc', mstsc), option('mstsc', 'mstsc', mstsc)] },
      { proto: 'vnc', launcher: 'auto', options: [option('auto', 'vncviewer', null, false), option('vncviewer', 'vncviewer', null, false)] },
      { proto: 'web', launcher: 'auto', options: [option('auto', 'system', null), option('system', 'system', null)] },
    ],
    detected_clients: [{ proto: 'ssh', id: 'putty', name: 'PuTTY', path: putty }],
    connection_test: null, last_action: null, browse_result: null, uninstall_status: null,
    diagnostics: [
      { name: 'Sessions', path: 'C:\\ProgramData\\eGuard\\tray\\ztna-sessions.json', ok: true, age_seconds: 3, detail: '420 bytes' },
      { name: 'Launch requests', path: 'C:\\ProgramData\\eGuard\\tray\\launch-requests.json', ok: false, age_seconds: null, detail: 'file not found' },
    ],
    logs: [{ name: 'agent.log', path: 'C:\\ProgramData\\eGuard\\logs\\agent.log', ok: true, content: '10:00:00 INFO sample line\n'.repeat(80) }],
    dlp: { status: 'active', enabled: true, scanner_loaded: true, max_file_scan_size_mb: 10, last_detection_unix: null, last_rule_id: null },
    dlp_acknowledged: false,
    device: {
      hostname: 'SAMPLE-PC', signed_in_user: 'sample.user', operating_system: 'Windows 11', architecture: 'x86_64', agent_id: 'sample-agent',
      agent_mode: 'active', agent_service: 'RUNNING', server_address: '192.0.2.10:50053', agent_binary_path: 'C:\\Program Files\\eGuard\\eguard-agent.exe',
      agent_binary_modified: String(now - 86400), agent_config_path: 'C:\\ProgramData\\eGuard\\agent.conf', tray_version: '0.0.0-sample', tray_process_id: '4242',
      posture_summary: '',
      posture_checks: [{ name: 'Agent service', status: 'pass', detail: 'RUNNING' }, { name: 'Agent configuration', status: 'pass', detail: 'Configuration present' }],
      applied_policy: [{ name: 'ZTNA enabled', value: 'true', source: 'Local applied agent.conf' }],
    },
  };
}

const request = (status, message) => ({ app_id: 'lab-ssh', target: '192.0.2.83', status, message, updated_at_unix: now });

export const STATES = {
  normal,
  failed: () => ({ ...normal(), pending_requests: [request('launch_failed', RAW_ERROR)], launch_failures: [{ app_id: 'lab-ssh', title: 'This device could not reach the eGuard server.', next_step: 'Check your network connection, then retry.', open_settings: false, detail: RAW_ERROR }] }),
  denied: () => { const s = normal(); Object.assign(s.bookmarks[3], { denied: true, policy_reason: 'Outside business hours' }); return s; },
  waiting: () => ({ ...normal(), pending_requests: [request('waiting_for_approval', 'Waiting for approval')] }),
  empty: () => ({ ...normal(), bookmarks: [], sessions: [] }),
  loading: () => null,
  stopped: () => {
    const s = normal(), device = { ...s.device, agent_service: 'STOPPED' };
    device.posture_checks = [{ name: 'Agent service', status: 'attention', detail: 'STOPPED' }, s.device.posture_checks[1]];
    return { ...s, status: 'stopped', status_label: 'Agent stopped', degraded: true, sessions: [], device };
  },
};
