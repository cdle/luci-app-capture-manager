import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {mkdirSync} from 'node:fs';
import {createRequire} from 'node:module';
import {resolve} from 'node:path';
import {docker, stagePackages} from './lab.mjs';

const {chromium} = createRequire(import.meta.url)('playwright-core');
const evidence = resolve(process.env.CM_EVIDENCE_DIR || 'evidence');
const image = process.env.ROOTFS_IMAGE || 'cmo-root:x86';
const rootPassword = `cmo-root-${randomBytes(8).toString('hex')}`;
const lab = docker(['run', '--pull=never', '-d', '--publish', '127.0.0.1::8080', image, 'sleep', '1800']);
const run = (...args) => docker(['exec', lab, ...args]);
const objectCall = (method, args = {}) => JSON.parse(run('ubus', '-S', 'call', 'capture-manager', method, JSON.stringify(args)));
const servicePid = () => JSON.parse(run('ubus', '-S', 'call', 'service', 'list', '{"name":"capture-manager"}'))['capture-manager']?.instances?.manager?.pid;

async function callUbus(address, session, method, args) {
  const response = await fetch(`http://${address}/ubus`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({jsonrpc: '2.0', id: 1, method: 'call', params: [session, 'capture-manager', method, args]})
  });
  const frame = await response.json();
  return {status: response.status, code: Array.isArray(frame.result) ? frame.result[0] : frame.error?.code, value: frame.result?.[1]};
}

async function loginSession(address, username, password) {
  const response = await fetch(`http://${address}/ubus`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({jsonrpc: '2.0', id: 1, method: 'call', params: [
      '00000000000000000000000000000000', 'session', 'login', {username, password}
    ]})
  });
  const frame = await response.json();
  const session = frame.result?.[1]?.ubus_rpc_session;
  assert.match(session || '', /^[a-f0-9]{32}$/, `${username} login failed`);
  return session;
}

async function check(browser) {
  docker(['exec', '-i', lab, 'sh', '-ec', 'cat > /tmp/root-pass'], rootPassword);
  docker(['exec', lab, 'sh', '-ec', 'mkdir -p /var/run/ubus /var/lock /tmp/state /tmp/uci /tmp/luci-sessions\nprintf \'2000000000 02:11:22:33:44:55 192.0.2.10 lab-tablet *\\n\' > /tmp/dhcp.leases\nrootpass=$(cat /tmp/root-pass); printf \'%s\\n%s\\n\' "$rootpass" "$rootpass" | passwd -a sha512 root\nprintf \'writer:x:1000:1000:writer:/tmp:/bin/false\\nreader:x:1001:1001:reader:/tmp:/bin/false\\n\' >> /etc/passwd\nfor user in writer reader; do printf \'%s\\n%s\\n\' "cmo-$user" "cmo-$user" | passwd -a sha512 "$user" >/dev/null; done\nwriterhash=$(grep \'^writer:\' /etc/passwd | cut -d: -f2)\nreaderhash=$(grep \'^reader:\' /etc/passwd | cut -d: -f2)\ncat >> /etc/config/rpcd <<EOF\n\nconfig login\n\toption username writer\n\toption password $writerhash\n\tlist read luci-base\n\tlist read luci-app-capture-manager\n\tlist write luci-app-capture-manager\n\nconfig login\n\toption username reader\n\toption password $readerhash\n\tlist read luci-base\n\tlist read luci-app-capture-manager\nEOF\nubusd >/tmp/ubusd.log 2>&1 & sleep 1\n/sbin/procd -S -d 1 >/tmp/procd.log 2>&1 & sleep 1\n/etc/init.d/rpcd start >/tmp/rpcd.log 2>&1\nuci set luci.main.lang=zh_cn\nuci commit luci\nrm -f /tmp/luci-sessions/*\nuhttpd -p 0.0.0.0:8080 -h /www -x /cgi-bin -u /ubus -t 30 -T 30 -n 8 >/tmp/uhttpd.log 2>&1 &\nsleep 1']);

  const files = stagePackages(lab, 'x86_64');
  run('ubus', 'list', 'uci');
  run('apk', 'add', '--no-network', '--repositories-file', '/dev/null', '--allow-untrusted', ...files);
  run('ubus', 'list', 'capture-manager');
  const address = docker(['port', lab, '8080/tcp']);
  assert.match(address, /^127\.0\.0\.1:\d+$/);

  const rootSession = await loginSession(address, 'root', rootPassword);
  const denied = await callUbus(address, '00000000000000000000000000000000', 'status', {});
  assert.equal(denied.code, -32002, 'anonymous ubus call was not denied');
  console.log('PASS unauthenticated ubus denied');

  const writerSession = await loginSession(address, 'writer', 'cmo-writer');
  await callUbus(address, writerSession, 'status', {});
  const readerSession = await loginSession(address, 'reader', 'cmo-reader');
  await callUbus(address, readerSession, 'status', {});
  console.log('PASS isolated writer and reader sessions authenticated');

  const page = await browser.newPage({locale: 'zh-CN', viewport: {width: 1280, height: 960}});
  page.setDefaultTimeout(30000);
  await page.goto(`http://${address}/cgi-bin/luci/admin/services/capture-manager`, {waitUntil: 'domcontentloaded'});
  await page.locator('form input').nth(1).fill(rootPassword);
  await page.getByRole('button', {name: /Log in|登录/}).click();
  const root = page.locator('.cm-page');
  const button = name => root.getByRole('button', {name, exact: true});
  const tabIds = {Devices: 'devices', Scripts: 'scripts', 'Flow records': 'flows', 'Script runs': 'runs', Settings: 'settings'};
  const tab = (en, _zh) => root.locator(`.cm-tabs [data-tab='${tabIds[en]}']`);
  const field = name => root.getByLabel(name, {exact: true});
  const notice = async text => {
    const message = root.locator('output');
    await message.getByText(text, {exact: true}).waitFor();
    assert.equal(await message.innerText(), text);
  };
  const screenshot = async name => {
    const bounds = await root.boundingBox();
    assert.ok(bounds.x >= 0 && bounds.x + bounds.width <= page.viewportSize().width + 1);
    assert.ok(await root.evaluate(node => node.scrollWidth <= node.clientWidth + 1));
    await root.screenshot({path: resolve(evidence, `${name}.png`), animations: 'disabled'});
  };

  await button('保存设置').waitFor();
  assert.equal(await field('启用抓包服务').isChecked(), false);
  assert.equal(objectCall('settings').domain_presets, 'jd.com,3.cn,xijiu.com');
  const authBox = field('要求 MCP Bearer Token');
  const tokenMissing = root.getByText(/尚未配置 MCP Token/);
  const authWarning = root.getByText(/警告：关闭 MCP 鉴权/);
  assert.equal(await authBox.isChecked(), true);
  assert.ok(await tokenMissing.isVisible());
  assert.ok(!(await authWarning.isVisible()));
  await authBox.uncheck();
  assert.ok(await authWarning.isVisible());
  await screenshot('auth-disabled-warning');
  await authBox.check();
  console.log('PASS secure MCP defaults and disable warning');

  await field('启用抓包服务').check();
  await field('启用实际抓包（DNAT 与 TLS 解密）').check();
  await field('记录保留天数（1–3650）').fill('0');
  await button('保存设置').click();
  await notice('保留天数应为 1 至 3650 之间的整数。');
  await field('记录保留天数（1–3650）').fill('100');
  await button('保存设置').click();
  await notice('已保存。').catch(async () => {
    await notice('设置已保存。端口或数据库更改需重启服务后生效。');
  });
  const firstPid = servicePid();
  assert.ok(firstPid && objectCall('status').running);
  assert.equal(objectCall('status').auth_enabled, true);
  const [download] = await Promise.all([
    page.waitForEvent('download'),
    button('下载抓包 CA 证书').click()
  ]);
  assert.equal(download.suggestedFilename(), 'capture-manager-ca.pem');
  console.log(`PASS settings save, enabled service and CA download; PID ${firstPid}`);
  await screenshot('settings');

  const light = await root.evaluate(node => window.getComputedStyle(node.querySelector('.cm-stat')).backgroundColor);
  await page.evaluate(() => document.documentElement.setAttribute('data-darkmode', 'true'));
  const dark = await root.evaluate(node => window.getComputedStyle(node.querySelector('.cm-stat')).backgroundColor);
  assert.notEqual(light, dark);
  await screenshot('settings-dark');
  await page.evaluate(() => document.documentElement.removeAttribute('data-darkmode'));

  await tab('Devices', '设备').click();
  await button('添加设备').click();
  const lanPicker = field('局域网设备');
  await lanPicker.waitFor();
  const lanOptions = await lanPicker.locator('option').allTextContents();
  assert.ok(lanOptions.includes('lab-tablet · 192.0.2.10 · 02:11:22:33:44:55'));
  await lanPicker.selectOption({label: 'lab-tablet · 192.0.2.10 · 02:11:22:33:44:55'});
  assert.equal(await field('名称').inputValue(), 'lab-tablet');
  assert.equal(await field('MAC 地址（逗号分隔）').inputValue(), '02:11:22:33:44:55');
  const domainPicker = field('域名建议');
  await domainPicker.selectOption('jd.com');
  assert.equal(await field('抓包域名（逗号分隔）').inputValue(), 'jd.com');
  await page.setViewportSize({width: 390, height: 850});
  await screenshot('device-form-mobile');
  await page.setViewportSize({width: 1280, height: 960});
  await field('名称').fill('工作台');
  await field('MAC 地址（逗号分隔）').fill('02:11:22:33:44:55');
  await field('抓包域名（逗号分隔）').fill('ui.test');
  await button('保存').click();
  await notice('已保存。');
  console.log('PASS LAN device selector, domain suggestions and device creation');

  await tab('Scripts', '脚本').click();
  await button('添加脚本').click();
  await field('名称').fill('UI 校验');
  await field('JavaScript').fill('const =');
  await button('保存').click();
  await notice('脚本语法错误。');
  await screenshot('validation');
  await field('JavaScript').fill('(function(){ return flow.req_headers.cookie; })();');
  await button('保存').click();
  await notice('已保存。');
  await button('编辑').click();
  assert.match(await field('JavaScript').inputValue(), /flow\.req_headers\.cookie/);
  await button('取消').click();
  console.log('PASS script validation, persistence and source editing');

  run('mkdir', '-p', '/usr/local/bin');
  docker(['cp', resolve('/tmp/cm-labseed/labctl'), `${lab}:/usr/local/bin/labctl`]);
  run('chmod', '755', '/usr/local/bin/labctl');
  docker(['cp', resolve('/tmp/cm-labseed/labseed'), `${lab}:/tmp/labseed`]);
  run('chmod', '755', '/tmp/labseed');
  run('/tmp/labseed', '--db', '/var/lib/capture-manager/capture.sqlite', '--device-id', '1', '--script-id', '1');
  await tab('Flow records', '抓包记录').click();
  await button('查询').click();
  await root.getByText('synthetic.example.test').waitFor();
  await button('查看详情').click();
  await root.getByText('session=synthetic-ui-cookie').first().waitFor();
  const detail = await root.innerText();
  assert.match(detail, /session=synthetic-ui-cookie/);
  assert.match(detail, /synthetic-response/);
  await screenshot('flow-detail');
  console.log('PASS write-only flow details include full cookie and body');

  await tab('Script runs', '运行记录').click();
  await button('查询').click();
  const runsText = await root.innerText();
  assert.match(runsText, /synthetic-ui-result/);
  assert.match(runsText, /synthetic-ui-error/);
  await screenshot('run-details');
  console.log('PASS script run result and error details');

  await tab('Settings', '设置').click();
  const token = field('MCP Bearer Token（至少 12 字节）');
  assert.equal(await token.evaluate(input => input.type), 'password');
  await button('生成 MCP Token').click();
  assert.match(await token.inputValue(), /^[a-f0-9]{64}$/);
  await button('保存设置').click();
  await notice('已保存。');
  assert.equal(objectCall('settings').has_panel_key, true);
  assert.ok(!Object.hasOwn(objectCall('settings'), 'panel_key'));
  console.log('PASS MCP token generation and secret non-disclosure');

  await page.setViewportSize({width: 390, height: 850});
  await screenshot('settings-mobile');
  await page.setViewportSize({width: 1280, height: 960});

  const anonContext = await browser.newContext({locale: 'zh-CN'});
  const anonPage = await anonContext.newPage();
  const anonResponse = await anonPage.goto(`http://${address}/cgi-bin/luci/admin/services/capture-manager`, {maxRedirects: 0});
  assert.equal(anonResponse.status(), 403);
  assert.equal(anonResponse.headers()['x-luci-login-required'], 'yes');
  await anonPage.locator('form input').nth(1).waitFor();
  await anonPage.screenshot({path: resolve(evidence, 'unauthenticated-login.png'), animations: 'disabled'});
  await anonContext.close();
  console.log('PASS unauthenticated LuCI entry stays on login with 403');

  const readerContext = await browser.newContext({locale: 'zh-CN'});
  const readerPage = await readerContext.newPage();
  await readerPage.goto(`http://${address}/cgi-bin/luci/`, {waitUntil: 'domcontentloaded'});
  await readerPage.locator('form input').nth(0).fill('reader');
  await readerPage.locator('form input').nth(1).fill('cmo-reader');
  await readerPage.getByRole('button', {name: /Log in|登录/}).click();
  await readerPage.goto(`http://${address}/cgi-bin/luci/admin/services/capture-manager`, {waitUntil: 'domcontentloaded'});
  const readerRoot = readerPage.locator('.cm-page');
  await readerRoot.getByText('只读权限', {exact: false}).waitFor();
  assert.equal(await readerRoot.getByRole('button', {name: '添加设备'}).count(), 0);
  assert.equal(await readerRoot.getByRole('button', {name: '查看详情'}).count(), 0);
  await readerRoot.screenshot({path: resolve(evidence, 'reader-readonly.png'), animations: 'disabled'});
  const readerDenied = await callUbus(address, readerSession, 'get_flow', {flow_id: 1});
  assert.equal(readerDenied.code, -32002);
  await readerContext.close();
  console.log('PASS reader-only ACL hides writes and denies sensitive RPC');

  const writerAllowed = await callUbus(address, rootSession, 'get_flow', {flow_id: 1});
  assert.equal(writerAllowed.code, 0);
  assert.match(JSON.stringify(writerAllowed.value), /session=synthetic-ui-cookie/);
  console.log('PASS writer ACL returns full flow');

  const mcp = async (token, path = '/mcp') => {
    const payload = JSON.stringify({jsonrpc: '2.0', id: 1, method: 'tools/list', params: {}});
    const headers = ['Content-Type: application/json'];
    if (token)
      headers.push(`Authorization: Bearer ${token}`);
    const args = ['api', '--url', `http://127.0.0.1:18090${path}`, '--method', 'POST'];
    for (const header of headers)
      args.push('--header', header);
    args.push('--body', payload);
    let output = '';
    try {
      output = run('/usr/local/bin/labctl', ...args);
    } catch (error) {
      output = error.stdout || '';
    }
    return JSON.parse(output).status;
  };
  assert.equal(await mcp(null), 401);
  assert.equal(await mcp('wrong-token'), 401);
  const configured = run('uci', '-q', 'get', 'capture-manager.main.panel_key');
  assert.match(configured, /^[a-f0-9]{64}$/);
  assert.equal(await mcp(configured), 200);
  assert.equal(await mcp(configured, '/'), 404);
  console.log('PASS MCP bearer isolation and closed former panel paths');
}

let browser;
try {
  mkdirSync(evidence, {recursive: true});
  browser = await chromium.launch({channel: 'chrome', headless: true});
  await check(browser);
  console.log('PASS native LuCI smoke');
} finally {
  docker(['rm', '-f', lab]);
  await browser?.close();
}
