import assert from 'node:assert/strict';
import {setTimeout as wait} from 'node:timers/promises';
import {docker, packages, stagePackages} from './lab.mjs';

const target = process.argv[2] ?? 'arm64';
const arch = {arm64: 'aarch64_generic', amd64: 'x86_64'}[target];
assert.ok(arch, 'expected arm64 or amd64');
const image = process.env.ROOTFS_IMAGE || (target === 'arm64' ? 'cmo-root:arm' : 'cmo-root:x86');

const boot = `mkdir -p /var/run/ubus /var/lock /tmp/state /tmp/uci /tmp/luci-sessions
ubusd & sleep 1
/sbin/procd -S -d 1 & sleep 1
/etc/init.d/rpcd start
exec sleep 1800`;
const reserve = target === 'arm64' && process.env.QEMU_RESERVED_VA;
const emulator = reserve ? ['-e', 'QEMU_RESERVED_VA'] : [];
const apkOptions = ['--no-network', '--repositories-file', '/dev/null'];
if (reserve) {
  apkOptions.push('--preserve-env');
  console.log(`ARM64 lab: QEMU_RESERVED_VA=${reserve}, apk --preserve-env`);
}
const lab = docker(['run', '--pull=never', '--network=none', '--platform', `linux/${target}`, ...emulator, '-d', image, 'sh', '-ec', boot]);
const run = (...args) => docker(['exec', lab, ...args]);
const shell = text => run('sh', '-ec', text);
const ubus = (method, args = {}) => JSON.parse(run('ubus', '-S', 'call', 'capture-manager', method, JSON.stringify(args)));
const pid = () => JSON.parse(run('ubus', '-S', 'call', 'service', 'list', '{"name":"capture-manager"}'))['capture-manager']?.instances?.manager?.pid;
const networkConfig = () => run('sha256sum', '/etc/config/firewall', '/etc/config/dhcp');
let client;
let sequence = 0;

function http(path, data, expected = 200) {
  const args = ['exec', '-i', client, 'curl', '-sS', '--max-time', '15', '-w', '\n%{http_code}'];
  if (data) args.push('-H', 'Content-Type: application/json', '-H', 'Accept: application/json, text/event-stream', '--data-binary', '@-');
  const text = docker([...args, `http://127.0.0.1:18090${path}`], JSON.stringify(data));
  const split = text.lastIndexOf('\n');
  assert.equal(Number(text.slice(split + 1)), expected, path);
  const body = text.slice(0, split);
  return data && body ? JSON.parse(body) : body;
}

function rpc(method, params = {}) {
  const reply = http('/mcp', {jsonrpc: '2.0', id: ++sequence, method, params});
  assert.equal(reply.id, sequence);
  assert.ok(!reply.error && reply.result, method);
  return reply.result;
}

const called = new Set();
function tool(name, values = {}, error) {
  const result = rpc('tools/call', {name, arguments: values});
  const text = result.content[0].text;
  called.add(name);
  if (error) {
    assert.ok(result.isError, name);
    assert.equal(text, error);
    return;
  }
  assert.ok(!result.isError, name);
  return JSON.parse(text);
}

async function confirmStatus(predicate) {
  let status;
  for (let attempt = 0; attempt < 30; attempt++) {
    await wait(400);
    status = ubus('status');
    if (predicate(status)) return status;
  }
  const {running, retention_days, config_revision, restart_required} = status;
  const saved = ubus('settings');
  throw new Error('service did not reach expected state: ' + JSON.stringify({pid: pid(), running, retention_days,
    config_revision, restart_required, sameSave: status.save_id === saved.save_id,
    savedEnabled: saved.enabled, savedDays: saved.retention_days}));
}

async function check() {
  assert.equal(docker(['inspect', '-f', '{{.HostConfig.NetworkMode}}', lab]), 'none');
  client = docker(['run', '--pull=never', '-d', '--network', `container:${lab}`, '--entrypoint', 'sleep', 'curlimages/curl:8.17.0', '1800']);
  console.log('Isolated OpenWrt lifecycle test; real DNAT/MITM chain uses tools/chain-e2e.sh');
  console.log(run('uname', '-m'), run('apk', '--version'));
  console.log(run('head', '-5', '/etc/openwrt_release'));
  assert.equal(shell('. /etc/openwrt_release; echo "$DISTRIB_ARCH"'), arch);
  const original = networkConfig();
  shell('test ! -e /etc/config/capture-manager');
  const files = stagePackages(lab, arch, process.env.OUT_DIR || undefined);
  shell('ubus -t 15 wait_for uci');
  console.log(run('apk', 'add', ...apkOptions, '--allow-untrusted', ...files));
  shell('ubus -t 15 wait_for capture-manager; test -s /usr/lib/lua/luci/i18n/capture-manager.zh-cn.lmo');
  const permissions = run('ls', '-l', '/etc/config/capture-manager');
  assert.ok(permissions.startsWith('-rw-------'));
  assert.equal(ubus('status').running, false);
  assert.equal(ubus('settings').enabled, '0');
  assert.equal(pid(), undefined);
  console.log('PASS default off, configuration 0600, translation installed');
  shell('uci set capture-manager.main.enabled=1; uci commit capture-manager');
  assert.ok(ubus('apply').ok);
  const initial = await confirmStatus(status => status.running);
  const initialPid = pid();
  assert.ok(initialPid > 0);
  assert.equal(initial.retention_days, 100);
  assert.match(http('/'), /Capture Manager/);
  assert.match(http('/capture-desk.js'), /CaptureDesk/);
  assert.match(http('/capture-desk.css'), /cm-lab/);
  assert.equal(http('/ca.pem').trim(), run('cat', '/etc/capture-manager/ca.pem').trim());
  assert.match(run('ls', '-l', '/etc/capture-manager/ca.key'), /^-rw-------/);
  const init = rpc('initialize', {protocolVersion: '2025-03-26', capabilities: {}, clientInfo: {name: 'component-check', version: '1'}});
  assert.equal(init.serverInfo.name, 'capture-manager');
  const names = rpc('tools/list').tools.map(item => item.name).sort();
  assert.equal(names.length, 14);
  const status = tool('get_status');
  assert.equal(status.mode, 'capture');
  assert.equal(status.db_type, 'sqlite');
  assert.equal(status.capture_enabled, false);
  assert.equal(status.ca_ready, true);
  assert.equal(status.firewall_active, false);
  assert.ok(status.instance_id && status.config_revision);
  assert.deepEqual(status, ubus('status'));
  assert.deepEqual(status, http('/api', {action: 'get_status'}));
  assert.deepEqual(tool('list_devices').devices, []);
  assert.deepEqual(tool('list_scripts').scripts, []);
  console.log(`PASS panel, JS, CSS, MCP initialize HTTP 200; SQLite; PID ${initialPid}`);
  const device = tool('create_device', {name: 'Test', macs: 'aa:bb:cc:dd:ee:01', domains: ''});
  const deviceKey = {device_id: device.id};
  tool('update_device', {...deviceKey, domains: 'DEMO.test.,demo.test'});
  assert.deepEqual(tool('get_device', deviceKey).domains, ['demo.test']);
  assert.deepEqual(tool('get_policy').devices[0].domains, ['demo.test']);
  const script = tool('create_script', {name: 'Syntax', code: 'const value = 1;', device_ids: String(device.id)});
  const scriptKey = {script_id: script.id};
  tool('update_script', {...scriptKey, code: 'const ='}, 'script syntax error');
  tool('update_script', {...scriptKey, code: 'const value = 2;'});
  assert.equal(http('/api', {action: 'list_scripts'}).scripts[0].code, 'const value = 2;');
  assert.equal(ubus('query', {payload: JSON.stringify({action: 'list_devices'})}).devices[0].id, device.id);
  assert.equal(ubus('query', {payload: JSON.stringify({action: 'delete_device', ...deviceKey})}).error, 'write permission required');
  assert.deepEqual(tool('search_flows', deviceKey).flows, []);
  tool('get_flow', {flow_id: 1}, 'event not found');
  assert.deepEqual(tool('list_script_runs', scriptKey).runs, []);
  assert.equal(http('/api', {action: 'simulate'}, 400).error, 'unknown operation');
  assert.equal(pid(), initialPid);
  console.log('PASS MCP, panel and ubus share edits; invalid syntax and read-channel writes rejected; empty history; get_flow not-found');
  shell('uci set capture-manager.main.retention_days=0; uci commit capture-manager');
  assert.equal(ubus('apply').error, 'invalid UCI settings');
  const unchanged = ubus('status');
  assert.equal(unchanged.retention_days, 100);
  assert.equal(unchanged.instance_id, initial.instance_id);
  assert.equal(unchanged.config_revision, initial.config_revision);
  assert.equal(pid(), initialPid);
  console.log('PASS invalid UCI rejected; running instance, revision and retention unchanged');
  shell('uci set capture-manager.main.retention_days=14; uci commit capture-manager');
  assert.ok(ubus('apply').ok);
  const applied = await confirmStatus(status => status.retention_days === 14 && status.config_revision !== initial.config_revision);
  assert.equal(applied.instance_id, initial.instance_id);
  assert.deepEqual(tool('get_status'), applied);
  assert.deepEqual(http('/api', {action: 'get_status'}), applied);
  assert.equal(pid(), initialPid);
  console.log(`PASS retention 100 -> 14 days; same PID ${initialPid}; MCP, panel and ubus status agree`);
  assert.ok(ubus('restart').ok);
  const restarted = await confirmStatus(status => status.running && status.instance_id !== initial.instance_id);
  assert.ok(restarted.instance_id && pid() && pid() !== initialPid);
  assert.equal(restarted.retention_days, 14);
  assert.equal(tool('get_device', deviceKey).name, 'Test');
  assert.equal(tool('list_scripts').scripts[0].code, 'const value = 2;');
  tool('delete_device', deviceKey, 'remove the device from saved scripts first');
  tool('delete_script', scriptKey);
  tool('delete_device', deviceKey);
  assert.deepEqual(tool('list_devices').devices, []);
  assert.deepEqual(tool('list_scripts').scripts, []);
  assert.deepEqual([...called].sort(), names);
  console.log(`PASS restart PID ${pid()}, persistence and deletion; exercised ${names.length} tool names: ${names.join(', ')}`);
  shell('uci set capture-manager.main.enabled=0; uci commit capture-manager');
  assert.ok(ubus('apply').ok);
  await confirmStatus(status => status.running === false);
  shell('test ! -S /var/run/capture-manager/control.sock');
  assert.equal(pid(), undefined);
  console.log('PASS disabled; no service PID or control socket');
  shell('uci set capture-manager.main.enabled=1; uci commit capture-manager');
  assert.ok(ubus('apply').ok);
  await confirmStatus(status => status.running);
  console.log(run('apk', 'del', ...apkOptions, ...packages));
  await wait(1200);
  for (const path of ['/etc/init.d/capture-manager', '/usr/libexec/rpcd/capture-manager', '/usr/sbin/capture-manager',
    '/www/luci-static/resources/capture-desk.js', '/www/luci-static/resources/view/capture-manager.js',
    '/usr/share/luci/menu.d/luci-app-capture-manager.json', '/usr/share/rpcd/acl.d/luci-app-capture-manager.json',
    '/usr/lib/lua/luci/i18n/capture-manager.zh-cn.lmo', '/var/run/capture-manager/control.sock']) run('test', '!', '-e', path);
  assert.equal(pid(), undefined);
  assert.equal(run('ubus', 'list').split('\n').includes('capture-manager'), false);
  assert.equal(networkConfig(), original);
  console.log('PASS uninstall while running; service, RPC, menu, assets and socket removed; firewall and DHCP files identical');
  console.log(shell('for path in /etc/config/capture-manager* /var/lib/capture-manager/*; do if [ -e "$path" ]; then echo "Retained: $path"; fi; done'));
}

try {
  await check();
  docker(['logs', lab]);
  console.log('PASS no crash diagnostics in command output or container logs');
} finally {
  docker(['rm', '-f', ...[client, lab].filter(Boolean)]);
}
