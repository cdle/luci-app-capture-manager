'use strict';
'require view';
'require rpc';
'require uci';
'require uqr';

const configName = 'capture-manager';
const declare = (method, params) => {
  const options = {object: configName, method, reject: true};
  if (params)
    options.params = params;
  return rpc.declare(options);
};

const api = {
  status: declare('status'),
  settings: declare('settings'),
  certificate: declare('certificate'),
  databaseCertificate: declare('database_certificate'),
  lanDevices: declare('lan_devices'),
  listDevices: declare('list_devices'),
  listScripts: declare('list_scripts'),
  searchFlows: declare('search_flows', {device_id: null, host: null, from: null, to: null, limit: null}),
  listScriptRuns: declare('list_script_runs', {script_id: null, limit: null}),
  listScriptRunsFull: declare('list_script_runs_full', {script_id: null, limit: null}),
  getFlow: declare('get_flow', {flow_id: null}),
  getScript: declare('get_script', {script_id: null}),
  createDevice: declare('create_device', {name: null, note: null, macs: null, domains: null, cidrs: null, enabled: null}),
  updateDevice: declare('update_device', {device_id: null, name: null, note: null, macs: null, domains: null, cidrs: null, enabled: null}),
  deleteDevice: declare('delete_device', {device_id: null}),
  createScript: declare('create_script', {name: null, code: null, device_ids: null, domains: null, enabled: null, type: null}),
  updateScript: declare('update_script', {script_id: null, name: null, code: null, device_ids: null, domains: null, enabled: null, type: null}),
  deleteScript: declare('delete_script', {script_id: null}),
  apply: declare('apply'),
  restart: declare('restart')
};

const uciSet = rpc.declare({object: 'uci', method: 'set', params: ['config', 'section', 'values'], reject: true});
const uciCommit = rpc.declare({object: 'uci', method: 'commit', params: ['config'], reject: true});

let fieldSequence = 0;

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null)
    node.textContent = text;
  if (className)
    node.className = className;
  return node;
}

function group(className, ...children) {
  const node = el('div', null, className);
  node.append(...children);
  return node;
}

function paragraph(text, className) {
  return el('p', text, className || 'cbi-section-descr');
}

function rawParagraph(text, className) {
  const node = el('p', null, className || 'cbi-section-descr');
  node.textContent = text;
  return node;
}

function randomHex(bytes) {
  const values = new Uint8Array(bytes);
  window.crypto.getRandomValues(values);
  return Array.from(values, value => value.toString(16).padStart(2, '0')).join('');
}

function controlWrap(label, control, extraClass, description) {
  const wrap = el('div', null, 'cbi-value cm-field' + (extraClass ? ' ' + extraClass : ''));
  const id = control.id || 'cm-field-' + (++fieldSequence);
  control.id = id;
  const title = el('label', label, 'cbi-value-title');
  title.htmlFor = id;
  const box = el('div', null, 'cbi-value-field');
  box.append(control);
  if (description) {
    const hint = el('div', description, 'cbi-value-description');
    box.append(hint);
  }
  wrap.append(title, box);
  return {wrap, input: control};
}

function field(label, value, type, options) {
  options = options || {};
  if (type === 'checkbox') {
    const wrap = el('div', null, 'cbi-value cm-field cm-check');
    const input = el('input');
    input.type = 'checkbox';
    input.checked = Boolean(value);
    input.id = 'cm-field-' + (++fieldSequence);
    input.disabled = Boolean(options.disabled);
    input.setAttribute('aria-label', label);
    const box = el('div', null, 'cbi-value-field');
    const check = el('label', null, 'cbi-checkbox');
    check.htmlFor = input.id;
    check.append(input, el('span', label));
    box.append(check);
    if (options.hint)
      box.append(el('div', options.hint, 'cbi-value-description'));
    wrap.append(box);
    return {wrap, input};
  }
  const input = el(type === 'textarea' ? 'textarea' : 'input');
  if (type !== 'textarea') {
    input.type = type === 'password' ? 'password' : (type || 'text');
    input.autocomplete = type === 'password' ? 'new-password' : 'off';
  } else {
    input.rows = options.rows || 12;
    input.spellcheck = false;
  }
  input.value = value === undefined || value === null ? '' : String(value);
  if (options.placeholder)
    input.placeholder = options.placeholder;
  if (options.disabled)
    input.disabled = true;
  if (options.min !== undefined)
    input.min = String(options.min);
  if (options.max !== undefined)
    input.max = String(options.max);
  input.className = type === 'textarea' ? 'cbi-input-textarea' : (type === 'password' ? 'cbi-input-password' : 'cbi-input-text');
  if (options.monospace) {
    input.classList.add('cm-code');
    input.style.fontFamily = 'var(--font-mono)';
  }
  if (options.readonly)
    input.readOnly = true;
  return controlWrap(label, input, options.wide ? 'cm-wide' : null, options.hint || null);
}

function selectField(label, choices, value, options) {
  options = options || {};
  const input = el('select');
  input.className = 'cbi-input-select';
  for (const [key, name] of choices) {
    const option = el('option', name);
    option.value = key;
    input.append(option);
  }
  if (value !== undefined && value !== null)
    input.value = String(value);
  if (options.disabled)
    input.disabled = true;
  return controlWrap(label, input, options.wide ? 'cm-wide' : null, options.hint || null);
}

function splitDomains(value) {
  return String(value || '').split(/[\s,]+/).map(item => item.trim().toLowerCase()).filter(Boolean);
}

function buildDomainSuggestions(devices, scripts, flows, presets) {
  const groups = {existing: [], presets: [], recent: []};
  const seen = new Set();
  const add = (bucket, raw) => {
    const value = String(raw || '').trim().toLowerCase();
    if (!value || /\s/.test(value) || seen.has(value))
      return;
    seen.add(value);
    groups[bucket].push(value);
  };
  for (const item of devices || [])
    for (const domain of item.domains || [])
      add('existing', domain);
  for (const item of scripts || [])
    for (const domain of item.domains || [])
      add('existing', domain);
  for (const domain of splitDomains(presets))
    add('presets', domain);
  for (const item of flows || [])
    add('recent', item.host);
  return groups;
}

function domainPicker(groups, domainsInput, addValue) {
  const picker = el('select');
  picker.className = 'cbi-input-select';
  const placeholder = el('option', _('Choose a domain to add…'));
  placeholder.value = '';
  picker.append(placeholder);
  const addGroup = (label, values) => {
    if (!values.length)
      return;
    const optgroup = document.createElement('optgroup');
    optgroup.label = label;
    for (const value of values) {
      const option = el('option', value);
      option.value = value;
      optgroup.append(option);
    }
    picker.append(optgroup);
  };
  addGroup(_('Existing domains'), groups.existing);
  addGroup(_('Common presets'), groups.presets);
  addGroup(_('Recent flow hosts'), groups.recent);
  if (!groups.existing.length && !groups.presets.length && !groups.recent.length) {
    const empty = el('option', _('No suggestions'));
    empty.value = '';
    empty.disabled = true;
    picker.append(empty);
    picker.disabled = true;
  }
  picker.onchange = () => {
    const value = picker.value;
    if (!value)
      return;
    if (addValue) {
      addValue(value);
    } else {
      const current = domainsInput.value.split(',').map(item => item.trim()).filter(Boolean);
      if (!current.some(item => item.toLowerCase() === value.toLowerCase())) {
        current.push(value);
        domainsInput.value = current.join(', ');
      }
    }
    picker.value = '';
  };
  return controlWrap(
    _('Domain suggestions'),
    picker,
    null,
    _('Pick a suggestion to add it as a tag.')
  );
}


function tagField(label, values, hint, placeholder, suggestions) {
  const box = el('div', null, 'cm-tags');
  const entry = el('input');
  entry.type = 'text';
  entry.className = 'cm-tag-entry';
  entry.placeholder = placeholder || _('Type a domain and press Enter');
  entry.autocomplete = 'off';
  const suggestionValues = Array.from(new Set((suggestions || [])
    .map(value => String(value).toLowerCase()).filter(Boolean)));
  if (suggestionValues.length) {
    const listId = 'cm-suggest-' + Math.random().toString(36).slice(2, 9);
    const datalist = el('datalist');
    datalist.id = listId;
    for (const value of suggestionValues) {
      const option = el('option');
      option.value = value;
      datalist.append(option);
    }
    entry.setAttribute('list', listId);
    entry.dataset.suggestions = JSON.stringify(suggestionValues);
    entry._datalist = datalist;
  }
  entry.spellcheck = false;
  const holder = el('input');
  holder.type = 'hidden';
  let items = [];
  const sync = () => { holder.value = items.join(', '); };
  const render = () => {
    box.replaceChildren();
    for (const value of items) {
      const chip = el('span', null, 'cm-chip');
      const remove = el('button', '\u00d7', 'cm-chip-remove');
      remove.type = 'button';
      remove.setAttribute('aria-label', _('Remove') + ' ' + value);
      remove.onclick = () => {
        items = items.filter(item => item !== value);
        sync();
        render();
        entry.focus();
      };
      chip.append(el('span', value), remove);
      box.append(chip);
    }
    box.append(entry, holder);
    if (entry._datalist)
      box.append(entry._datalist);
  };
  const add = raw => {
    for (const part of String(raw || '').split(/[\s,;]+/)) {
      const value = part.trim().toLowerCase();
      if (value && !items.includes(value))
        items.push(value);
    }
    sync();
    render();
  };
  entry.onkeydown = event => {
    if (event.key === 'Enter' || event.key === ',') {
      event.preventDefault();
      add(entry.value);
      entry.value = '';
      entry.focus();
    } else if (event.key === 'Backspace' && !entry.value && items.length) {
      items.pop();
      sync();
      render();
      entry.focus();
    }
  };
  entry.onpaste = event => {
    const text = (event.clipboardData || window.clipboardData).getData('text');
    if (/[\s,;]/.test(text)) {
      event.preventDefault();
      add(text);
      entry.value = '';
      entry.focus();
    }
  };
  entry.onchange = () => {
    const known = entry.dataset.suggestions ? JSON.parse(entry.dataset.suggestions) : [];
    if (known.includes(entry.value.trim().toLowerCase())) {
      add(entry.value);
      entry.value = '';
      entry.focus();
    }
  };
  entry.onblur = () => {
    if (entry.value.trim()) {
      add(entry.value);
      entry.value = '';
    }
  };
  box.onclick = () => entry.focus();
  items = (values || []).map(value => String(value).toLowerCase()).filter(Boolean);
  sync();
  render();
  const wrapped = controlWrap(label, box, 'cm-wide', hint);
  return {wrap: wrapped.wrap, input: holder, add};
}

function flattenDomainSuggestions(groups) {
  const values = [];
  for (const group of Object.values(groups || {}))
    for (const value of group || [])
      values.push(value);
  return values;
}

function chipRow(values, emptyText) {
  const row = el('div', null, 'cm-chiprow');
  if (!values || !values.length) {
    row.append(el('span', emptyText || '', 'cm-muted'));
    return row;
  }
  for (const value of values)
    row.append(el('span', value, 'cm-chip cm-chip-static'));
  return row;
}

function lanPicker(devices, nameInput, macInput) {
  const picker = el('select');
  picker.className = 'cbi-input-select';
  const placeholder = el('option', devices.length
    ? _('Select a LAN device (optional)')
    : _('No DHCP leases or neighbors found; enter manually'));
  placeholder.value = '';
  picker.append(placeholder);
  devices.forEach((device, index) => {
    const option = el('option', [
      device.name || _('Unknown host'),
      device.ip || '-',
      device.mac
    ].join(' · '));
    option.value = String(index);
    picker.append(option);
  });
  picker.disabled = !devices.length;
  picker.onchange = () => {
    if (picker.value === '')
      return;
    const device = devices[Number(picker.value)];
    if (!device)
      return;
    macInput.value = device.mac;
    nameInput.value = device.name || device.ip || device.mac;
  };
  return controlWrap(
    _('LAN device'),
    picker,
    null,
    _('DHCP leases and neighbors are merged by MAC. Selecting a device fills its name and MAC; both remain editable.')
  );
}

function unwrap(result) {
  if (result && result.error)
    throw new Error(_(result.error));
  return result;
}

function statCard(label, value) {
  const node = el('div', null, 'cm-stat');
  node.append(el('span', label, 'cm-stat-label'), el('span', value, 'cm-stat-value'));
  return node;
}

function isApplied(latest, previous, desired, reboot) {
  if (!latest.running || latest.paused || !latest.instance_id || !latest.config_revision ||
      latest.config_revision === previous.config_revision || latest.save_id !== desired.save_id ||
      latest.retention_days !== Number(desired.retention_days) ||
      latest.auth_enabled !== (desired.auth_enabled === '1') ||
      latest.capture_enabled !== (desired.capture_enabled === '1'))
    return false;
  if (reboot && latest.instance_id === previous.instance_id)
    return false;
  if (latest.restart_required)
    return !reboot;
  return latest.port === desired.port && latest.db_type === desired.db_type;
}

function downloadPEM(pem, filename) {
  const link = el('a');
  link.href = URL.createObjectURL(new Blob([pem], {type: 'application/x-pem-file'}));
  link.download = filename;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

function formatHeaders(headers) {
  return JSON.stringify(headers || {}, null, 2);
}

return view.extend({
  load() {
    if (!document.getElementById('capture-manager-css')) {
      document.head.append(E('link', {
        id: 'capture-manager-css',
        rel: 'stylesheet',
        href: L.resource('capture-manager.css')
      }));
    }
    return Promise.resolve();
  },

  render() {
    const root = el('div', null, 'cm-page cbi-map cm-root');
    const writable = L.hasViewPermission() === true;
    const subtitle = paragraph('');
    const statusCards = el('div', null, 'cm-stats');
    const title = group('cm-title', el('h2', _('Capture Manager')));
    const header = group('cm-head', title, subtitle, statusCards);
    const tabs = el('div', null, 'cm-tabs');
    tabs.setAttribute('role', 'tablist');
    const message = el('output', null, 'cm-notice');
    message.setAttribute('role', 'status');
    const page = el('div', null, 'cm-content cbi-section');
    root.append(header, tabs, message, page);

    let currentTab = 'overview';
    let renderGeneration = 0;
    const flowFilter = {host: '', device_id: '', limit: '50'};
    const runFilter = {script_id: '', limit: '50'};

    function setNotice(text, kind) {
      message.textContent = text || '';
      message.className = 'cm-notice' + (kind ? ' cm-' + kind : '');
    }

    function actionButton(text, handler, kind, options) {
      options = options || {};
      const classes = kind === 'primary' ? 'btn cbi-button cbi-button-action important' :
        kind === 'danger' ? 'btn cbi-button cbi-button-negative' : 'btn cbi-button cbi-button-neutral';
      const node = el('button', text, classes + (options.className ? ' ' + options.className : ''));
      node.type = 'button';
      if (options.disabled)
        node.disabled = true;
      if (options.title)
        node.title = options.title;
      node.onclick = async () => {
        if (node.disabled)
          return;
        const previous = node.disabled;
        node.disabled = true;
        node.classList.add('spinning');
        try {
          await handler();
        } catch (error) {
          setNotice(error && error.message ? error.message : String(error), 'fail');
        } finally {
          node.classList.remove('spinning');
          if (document.contains(node))
            node.disabled = previous;
        }
      };
      return node;
    }

    async function loadStatus() {
      try {
        const result = await api.status();
        return result && typeof result === 'object' ? result : {running: false};
      } catch {
        return {running: false};
      }
    }

    function displayStatus(status) {
      const running = status.running === true;
      const paused = status.paused === true;
      const capture = status.capture_enabled === true;
      let label = _('Stopped');
      if (running && paused) {
        label = _('Paused');
      } else if (running && !capture) {
        label = _('Capture off');
      } else if (running) {
        label = _('Running');
      }
      if (running) {
        subtitle.textContent = [
          capture ? _('Capturing configured devices and domains only.') : _('Service is up but capture is off; no traffic is redirected.'),
          status.restart_required ? _('Restart required') : ''
        ].filter(Boolean).join(' · ');
      } else {
        subtitle.textContent = _('Enable the service in LuCI to manage devices and scripts.');
      }
      const storage = (status.db_type === 'postgres' ? 'PostgreSQL' : 'SQLite') +
        ' · ' + _('Local port') + ' ' + (status.port || '-');
      statusCards.replaceChildren(
        statCard(_('Service'), label),
        statCard(_('Capture'), capture ? _('Enabled') : _('Disabled')),
        statCard(_('Storage'), storage)
      );
    }

    async function loadSuggestions() {
      const [lan, devices, scripts, flows, settings] = await Promise.all([
        writable ? api.lanDevices().catch(() => ({devices: []})) : Promise.resolve({devices: []}),
        api.listDevices().catch(() => ({devices: []})),
        api.listScripts().catch(() => ({scripts: []})),
        api.searchFlows({limit: 100}).catch(() => ({flows: []})),
        api.settings().catch(() => ({}))
      ]);
      return {
        lanDevices: Array.isArray(lan && lan.devices) ? lan.devices : [],
        allDevices: Array.isArray(devices && devices.devices) ? devices.devices : [],
        domainGroups: buildDomainSuggestions(
          devices && devices.devices,
          scripts && scripts.scripts,
          flows && flows.flows,
          settings && settings.domain_presets
        )
      };
    }


    async function renderOverview(status) {
      const [devicesData, scriptsData, flowsData, runsData] = await Promise.all([
        api.listDevices().catch(() => ({devices: []})),
        api.listScripts().catch(() => ({scripts: []})),
        api.searchFlows({limit: 5}).catch(() => ({flows: []})),
        (writable ? api.listScriptRunsFull : api.listScriptRuns)({limit: 20}).catch(() => ({runs: []}))
      ]);
      const devices = Array.isArray(devicesData.devices) ? devicesData.devices : [];
      const scripts = Array.isArray(scriptsData.scripts) ? scriptsData.scripts : [];
      const flows = Array.isArray(flowsData.flows) ? flowsData.flows : [];
      const runs = Array.isArray(runsData.runs) ? runsData.runs : [];
      const enabledDevices = devices.filter(item => item.enabled).length;
      const enabledScripts = scripts.filter(item => item.enabled).length;
      const failedRuns = runs.filter(item => !item.ok).length;
      const deviceName = id => {
        const found = devices.find(item => item.id === id);
        return found ? found.name : '#' + id;
      };
      const cards = group('cm-stats',
        statCard(_('Devices capturing'), enabledDevices + ' / ' + devices.length),
        statCard(_('Scripts enabled'), enabledScripts + ' / ' + scripts.length),
        statCard(_('Latest flow'), flows.length ? flows[0].host + ' · ' + new Date(flows[0].created_at).toLocaleTimeString() : _('None yet')),
        statCard(_('Recent script runs'), runs.length ? (runs.length - failedRuns) + ' ' + _('Success') + (failedRuns ? ' · ' + failedRuns + ' ' + _('Failed') : '') : _('None yet'))
      );
      const quick = group('cm-actions');
      if (writable)
        quick.append(actionButton(_('Add device'), () => editDevice(null), 'primary'));
      quick.append(
        actionButton(_('Download capture CA certificate'), async () => {
          const result = unwrap(await api.certificate());
          if (!result.pem)
            throw new Error(_('No capture CA certificate available. Start the service and refresh.'));
          downloadPEM(result.pem, result.filename || 'capture-manager-ca.pem');
        }),
        actionButton(_('View flow records'), async () => show('flows')),
        actionButton(_('Settings'), async () => show('settings'))
      );
      const steps = el('ol', null, 'cm-steps');
      steps.append(
        el('li', _('Add the device from the LAN list and choose the domains to capture.')),
        el('li', _('Install the CA certificate on that device and trust it.')),
        el('li', _('Open the captured app or site, then check flow records here.'))
      );
      const certPort = Number(status && status.port || 18090) + 1;
      const certURL = 'http://' + window.location.hostname + ':' + certPort + '/capture-manager-ca.pem';
      const qrBox = el('div', null, 'cm-qr');
      try {
        qrBox.innerHTML = uqr.renderSVG(certURL, {pixelSize: 6, whiteColor: 'white', blackColor: 'black'});
      } catch {
        qrBox.append(el('span', certURL, 'cm-muted'));
      }
      const iosSteps = el('ol', null, 'cm-steps');
      iosSteps.append(
        el('li', _('Scan the QR code with the camera and download the profile.')),
        el('li', _('Settings → General → VPN & Device Management: install the profile.')),
        el('li', _('Settings → General → About → Certificate Trust Settings: enable full trust for Capture Manager.'))
      );
      const androidSteps = el('ol', null, 'cm-steps');
      androidSteps.append(
        el('li', _('Scan the QR code and download the certificate file.')),
        el('li', _('Settings → Security → Encryption & credentials → Install a certificate → CA certificate.')),
        el('li', _('Note: Android apps may not trust user-installed CAs by default.'))
      );
      const certSection = group('cm-cert',
        group('cm-cert-main',
          qrBox,
          group('cm-cert-text',
            el('div', _('Scan with the device to download the capture CA certificate.')),
            el('a', certURL, 'cm-cert-url')
          )
        ),
        group('cm-cert-cols',
          group('cm-cert-col', el('strong', 'iPhone / iPad'), iosSteps),
          group('cm-cert-col', el('strong', 'Android'), androidSteps)
        )
      );
      certSection.querySelector('.cm-cert-url').href = certURL;
      const blocks = [
        el('h3', _('Overview')),
        cards,
        quick,
        el('h3', _('Getting started')),
        steps,
        el('h3', _('Install CA certificate on device')),
        certSection
      ];
      if (flows.length) {
        const list = el('div', null, 'cm-list');
        for (const item of flows) {
          list.append(group('cm-item',
            group('cm-item-head',
              el('strong', item.host),
              el('span', new Date(item.created_at).toLocaleString(), 'cm-meta')),
            group('cm-meta', el('div', [
              deviceName(item.device_id),
              item.method || '',
              item.path || '',
              item.status ? 'HTTP ' + item.status : ''
            ].filter(Boolean).join(' · ')))
          ));
        }
        blocks.push(el('h3', _('Latest flows')), list);
      }
      page.replaceChildren(...blocks);
    }

    async function renderSettings(status) {
      const [values, suggestions] = await Promise.all([
        api.settings().then(unwrap),
        loadSuggestions().catch(() => ({domainGroups: []}))
      ]);
      const enabled = field(_('Enable capture service'), values.enabled === '1', 'checkbox', {disabled: !writable});
      const captureEnabled = field(_('Enable actual capture (DNAT and TLS interception)'), values.capture_enabled === '1', 'checkbox', {disabled: !writable});
      const port = field(_('MCP loopback port'), values.port, 'number', {
        min: 1, max: 65535, disabled: !writable,
        hint: _('Listens on 127.0.0.1 only.')
      });
      const retention = field(_('Retention in days (1–3650)'), values.retention_days, 'number', {min: 1, max: 3650, disabled: !writable});
      const db = selectField(_('Storage'), [['sqlite', 'SQLite'], ['postgres', 'PostgreSQL']], values.db_type || 'sqlite', {disabled: !writable});
      const path = field(_('Absolute SQLite path'), values.db_path, 'text', {wide: true, disabled: !writable});
      const presets = tagField(_('Domain suggestion presets'),
        splitDomains(values.domain_presets === undefined ? '' : values.domain_presets),
        _('Shown as suggestions in the device and script editors. Start typing to match known domains.'),
        null, flattenDomainSuggestions(suggestions.domainGroups));
      const host = field(_('Server'), values.pg_host, 'text', {disabled: !writable});
      const pgPort = field(_('Database port'), values.pg_port, 'number', {min: 1, max: 65535, disabled: !writable});
      const database = field(_('Dedicated database'), values.pg_dbname, 'text', {disabled: !writable});
      const user = field(_('Database user'), values.pg_user, 'text', {disabled: !writable});
      const keep = _('Already set; leave blank to keep');
      const secret = field(_('Database secret'), '', 'password', {
        disabled: !writable, placeholder: values.has_pg_secret ? keep : _('Not set')
      });
      const tls = selectField(_('TLS verification'), [
        ['verify-full', _('Verify certificate and hostname')],
        ['disable', _('Off (isolated tests only)')]
      ], values.pg_sslmode || 'verify-full', {disabled: !writable});
      const hasToken = Boolean(values.has_panel_key || values.has_mcp_token);
      const auth = field(_('Require MCP Bearer token'), values.auth_enabled !== '0', 'checkbox', {disabled: !writable});
      const key = field(_('MCP Bearer token (at least 12 bytes)'), '', 'password', {
        disabled: !writable, placeholder: hasToken ? keep : _('Not set')
      });
      const authHelp = paragraph(_('The LuCI page always requires a logged-in LuCI session with capture-manager ACL permission. This switch only controls the loopback /mcp endpoint, which requires Authorization: Bearer <token>; a LuCI session cannot substitute for the MCP token.'));
      const authWarning = paragraph(_('Warning: disabling MCP authentication exposes flows (including cookies) and script editing to any local process that can reach the loopback MCP port. The LuCI page remains protected by LuCI login and ACL. Only disable this on an isolated test network.'), 'cbi-section-descr cm-notice cm-warn');
      const tokenHelp = paragraph(_('Generate creates a new 64-character token. Copy it before saving; leaving the field blank keeps the current token. Saving a new token rotates MCP access immediately; update MCP clients.'));
      const tokenMissing = paragraph(_('No MCP token is configured; /mcp requests are rejected with 401 until you generate or enter a token.'));
      const generateToken = actionButton(_('Generate MCP token'), async () => {
        key.input.value = randomHex(32);
        key.input.type = 'text';
        key.input.focus();
        key.input.select();
        dependencies();
      });
      if (!writable)
        generateToken.hidden = true;
      const tokenRow = group('cm-actions', key.input, generateToken);
      key.wrap.querySelector('.cbi-value-field').replaceChildren(tokenRow);
      const postgres = group('cm-grid', host.wrap, pgPort.wrap, database.wrap, user.wrap, secret.wrap, tls.wrap);
      const sqlite = group('cm-grid', path.wrap);
      const captureDownload = actionButton(_('Download capture CA certificate'), async () => {
        const result = unwrap(await api.certificate());
        if (!result.pem)
          throw new Error(_('No capture CA certificate available. Start the service and refresh.'));
        downloadPEM(result.pem, result.filename || 'capture-manager-ca.pem');
      });
      const databaseDownload = actionButton(_('Download database CA certificate'), async () => {
        const result = unwrap(await api.databaseCertificate());
        if (!result.pem)
          throw new Error(_('No valid PostgreSQL CA certificate configured.'));
        downloadPEM(result.pem, result.filename || 'postgres-ca.pem');
      });
      const captureRow = group('cm-actions', captureDownload);
      const databaseRow = group('cm-actions', databaseDownload);
      const help = paragraph(_('The default /var directory may be volatile. For persistence, use a dedicated local mount.'));
      const pgHelp = paragraph(_('Use an empty, dedicated database. Optional database trust anchor: /etc/capture-manager/postgres-ca.pem.'));

      function dependencies() {
        postgres.hidden = pgHelp.hidden = databaseRow.hidden = db.input.value !== 'postgres';
        sqlite.hidden = help.hidden = !postgres.hidden;
        key.wrap.hidden = authHelp.hidden = tokenHelp.hidden = !auth.input.checked;
        authWarning.hidden = auth.input.checked;
        tokenMissing.hidden = !auth.input.checked || hasToken || key.input.value !== '';
        captureEnabled.wrap.hidden = !enabled.input.checked;
      }

      enabled.input.onchange = db.input.onchange = auth.input.onchange = dependencies;
      key.input.oninput = dependencies;
      dependencies();

      const numberValue = (control, max) => {
        const value = control.input.valueAsNumber;
        if (!Number.isInteger(value) || value < 1 || value > max)
          throw new Error(max === 3650 ? _('Enter 1 to 3650 days.') : _('Enter a port from 1 to 65535.'));
        return String(value);
      };

      const applySettings = async reboot => {
        if (!writable)
          throw new Error(_('Write access required.'));
        const previous = Object.assign({}, status);
        const desired = Object.assign({}, values);
        if (reboot) {
          if (!window.confirm(_('Restart the service with saved settings? Unsaved changes will be lost.')))
            return;
        } else {
          const expected = enabled.input.checked;
          const update = {
            enabled: expected ? '1' : '0',
            save_id: randomHex(16)
          };
          if (expected || (values.enabled !== '1' && !status.running)) {
            Object.assign(update, {
              port: numberValue(port, 65535),
              retention_days: numberValue(retention, 3650),
              capture_enabled: captureEnabled.input.checked ? '1' : '0',
              db_type: db.input.value,
              auth_enabled: auth.input.checked ? '1' : '0',
              domain_presets: presets.input.value.trim()
            });
            if (update.db_type === 'sqlite') {
              update.db_path = path.input.value.trim();
              if (!/^\/(?:[^/]+\/)*[^/]+$/.test(update.db_path) ||
                  update.db_path.split('/').some(part => part === '.' || part === '..'))
                throw new Error(_('Enter an absolute SQLite file path.'));
            } else {
              Object.assign(update, {
                pg_host: host.input.value.trim(),
                pg_port: numberValue(pgPort, 65535),
                pg_user: user.input.value.trim(),
                pg_dbname: database.input.value.trim(),
                pg_sslmode: tls.input.value
              });
              if (!update.pg_host || /[/?#@\s]/.test(update.pg_host) || !update.pg_user || !update.pg_dbname)
                throw new Error(_('Enter the server, database and user.'));
              if (secret.input.value)
                update.pg_secret = secret.input.value;
            }
            if (auth.input.checked && key.input.value) {
              if (new TextEncoder().encode(key.input.value).length < 12)
                throw new Error(_('The MCP bearer token needs at least 12 bytes.'));
              update.panel_key = key.input.value;
            }
          }
          Object.assign(desired, update);
          await uciSet(configName, 'main', update);
          await uciCommit(configName);
          secret.input.value = '';
          key.input.value = '';
        }
        const result = unwrap(await (reboot ? api.restart() : api.apply()));
        if (!result.ok)
          throw new Error(result.error ? _(result.error) : _('Service operation failed. Check the system log.'));
        const expected = reboot ? values.enabled === '1' : enabled.input.checked;
        let latest = null;
        let confirmed = false;
        for (let attempt = 0; attempt < 30; attempt++) {
          await new Promise(resolve => window.setTimeout(resolve, 400));
          latest = await loadStatus();
          if (expected) {
            confirmed = isApplied(latest, previous, desired, reboot);
          } else if (latest.running === false) {
            const saved = await api.settings();
            confirmed = saved.enabled === '0' && saved.save_id === desired.save_id;
          }
          if (confirmed)
            break;
        }
        await show('settings');
        if (!confirmed)
          throw new Error(_('Change not confirmed. Refresh and check the system log.'));
        if (!expected && (values.enabled === '1' || status.running))
          setNotice(_('Service disabled. Other edits were not saved.'), 'warn');
        else if (latest.restart_required)
          setNotice(_('Saved. Restart to change the port or database.'), 'good');
        else
          setNotice(reboot ? _('Service restarted.') : _('Saved.'), 'good');
      };

      const actions = el('div', null, 'cm-actions');
      if (writable) {
        actions.append(actionButton(_('Save settings'), () => applySettings(false), 'primary'));
        if (values.enabled === '1')
          actions.append(actionButton(_('Restart service'), () => applySettings(true)));
      }
      const blocks = [
        el('h3', _('Service settings')),
        paragraph(_('Port and database changes require a restart; data is not migrated.')),
        group('cm-form',
          el('h4', _('Capture')),
          group('cm-grid', enabled.wrap, captureEnabled.wrap, presets.wrap),
          el('h4', _('Storage and retention')),
          group('cm-grid', retention.wrap, db.wrap),
          sqlite,
          help,
          captureRow,
          postgres,
          pgHelp,
          databaseRow,
          el('h4', _('MCP access')),
          group('cm-grid', port.wrap, auth.wrap),
          key.wrap,
          tokenMissing,
          authHelp,
          tokenHelp,
          authWarning
        )
      ];
      if (writable)
        blocks.push(actions);
      page.replaceChildren(...blocks);
    }

    async function renderDevices() {
      const data = unwrap(await api.listDevices());
      const devices = Array.isArray(data.devices) ? data.devices : [];
      const heading = group('cm-section-actions',
        el('h3', _('Devices') + ' · ' + devices.length),
        writable ? actionButton(_('Add device'), () => editDevice(null), 'primary') : ''
      );
      page.replaceChildren(heading);
      if (!devices.length) {
        page.append(paragraph(_('No configured devices.')));
        return;
      }
      const list = el('div', null, 'cm-list');
      for (const item of devices) {
        const line = group('cm-item-head',
          el('strong', '#' + item.id + '  ' + item.name),
          el('span', item.enabled ? _('Enabled') : _('Disabled'), 'cm-badge ' + (item.enabled ? 'cm-ok' : ''))
        );
        const actions = el('div', null, 'cm-actions');
        if (writable) {
          actions.append(
            actionButton(item.enabled ? _('Disable') : _('Enable'), async () => {
              unwrap(await api.updateDevice({
                device_id: item.id, name: item.name, note: item.note || '',
                enabled: !item.enabled, macs: (item.macs || []).join(', '),
                domains: (item.domains || []).join(', ')
              }));
              await show('devices');
              setNotice(item.enabled ? _('Disabled.') : _('Enabled.'), 'good');
            }),
            actionButton(_('Edit'), () => editDevice(item)),
            actionButton(_('Delete'), async () => {
              if (!window.confirm(_('Delete this item?') + '\n' + item.name))
                return;
              unwrap(await api.deleteDevice({device_id: item.id}));
              await show('devices');
              setNotice(_('Deleted.'), 'good');
            }, 'danger')
          );
        }
        line.append(actions);
        const meta = group('cm-meta',
          chipRow(item.macs, ''),
          chipRow(item.domains, _('No domains')),
          item.note ? el('div', item.note) : ''
        );
        list.append(group('cm-item', line, meta));
      }
      page.append(list);
    }

    async function editDevice(item) {
      if (!writable)
        return;
      const suggestions = await loadSuggestions();
      const name = field(_('Name'), item ? item.name : '');
      const note = field(_('Note (optional)'), item ? item.note || '' : '');
      const enabled = field(_('Enabled'), item ? item.enabled : true, 'checkbox');
      const macs = tagField(_('MAC addresses'), item ? item.macs || [] : [],
        _('Usually one. Start typing to match a LAN device.'),
        'aa:bb:cc:dd:ee:ff',
        suggestions.lanDevices.map(device => device.mac).filter(Boolean));
      const domains = tagField(_('Capture domains'), item ? item.domains || [] : [],
        _('Start typing for suggestions. Press Enter to add; pasting a list splits automatically.'),
        null, flattenDomainSuggestions(suggestions.domainGroups));
      const domainPick = domainPicker(suggestions.domainGroups, domains.input, domains.add);
      const lanField = item ? null : lanPicker(suggestions.lanDevices, name.input, {set value(v) { macs.add(v); }});
      const grid = group('cm-form');
      if (lanField)
        grid.append(lanField.wrap);
      grid.append(name.wrap, note.wrap, enabled.wrap, macs.wrap, domains.wrap, domainPick.wrap);
      const save = async () => {
        const payload = {
          name: name.input.value,
          note: note.input.value,
          enabled: enabled.input.checked,
          macs: macs.input.value,
          domains: domains.input.value
        };
        if (item) {
          payload.device_id = item.id;
          unwrap(await api.updateDevice(payload));
        } else {
          unwrap(await api.createDevice(payload));
        }
        await show('devices');
        setNotice(_('Saved.'), 'good');
      };
      page.replaceChildren(
        el('h3', item ? _('Edit device') : _('Add device')),
        paragraph(_('Use exact names or *.example.com patterns. Only listed MACs are redirected.')),
        grid,
        group('cm-actions',
          actionButton(_('Save'), save, 'primary'),
          actionButton(_('Cancel'), async () => show('devices'))
        )
      );
    }

    async function renderScripts() {
      const [data, devicesData] = await Promise.all([
        api.listScripts().then(unwrap),
        api.listDevices().catch(() => ({devices: []}))
      ]);
      const deviceNames = {};
      for (const device of (Array.isArray(devicesData.devices) ? devicesData.devices : []))
        deviceNames[device.id] = device.name;
      const scripts = Array.isArray(data.scripts) ? data.scripts : [];
      const heading = group('cm-section-actions',
        el('h3', _('Scripts') + ' · ' + scripts.length),
        writable ? actionButton(_('Add script'), () => editScript(null), 'primary') : ''
      );
      page.replaceChildren(heading);
      if (!scripts.length) {
        page.append(paragraph(_('No saved scripts.')));
        return;
      }
      const list = el('div', null, 'cm-list');
      for (const item of scripts) {
        const line = group('cm-item-head',
          el('strong', '#' + item.id + '  ' + item.name),
          el('span', item.enabled ? _('Enabled') : _('Disabled'), 'cm-badge ' + (item.enabled ? 'cm-ok' : ''))
        );
        const actions = el('div', null, 'cm-actions');
        if (writable) {
          actions.append(
            actionButton(item.enabled ? _('Disable') : _('Enable'), async () => {
              const full = unwrap(await api.getScript({script_id: item.id}));
              unwrap(await api.updateScript({
                script_id: item.id, name: full.name, enabled: !item.enabled,
                device_ids: (full.device_ids || []).join(', '),
                domains: (full.domains || []).join(', '), code: full.code || ''
              }));
              await show('scripts');
              setNotice(item.enabled ? _('Disabled.') : _('Enabled.'), 'good');
            }),
            actionButton(_('Edit'), () => editScript(item)),
            actionButton(_('Delete'), async () => {
              if (!window.confirm(_('Delete this item?') + '\n' + item.name))
                return;
              unwrap(await api.deleteScript({script_id: item.id}));
              await show('scripts');
              setNotice(_('Deleted.'), 'good');
            }, 'danger')
          );
        }
        line.append(actions);
        const deviceText = (item.device_ids || []).length
          ? (item.device_ids || []).map(id => deviceNames[id] || '#' + id).join(', ')
          : _('All devices');
        list.append(group('cm-item',
          line,
          group('cm-meta',
            el('div', _('Devices') + ': ' + deviceText),
            chipRow(item.domains, _('All domains'))
          )
        ));
      }
      page.append(list);
    }

    async function editScript(item) {
      if (!writable)
        return;
      const full = item ? unwrap(await api.getScript({script_id: item.id})) : {name: '', enabled: true, device_ids: [], domains: [], code: ''};
      const suggestions = await loadSuggestions();
      const name = field(_('Name'), full.name);
      const enabled = field(_('Enabled'), full.enabled, 'checkbox');
      const typeSelect = el('select');
      for (const [value, label] of [['', _('Observe (run after capture)')],
          ['http-request', 'http-request'], ['http-response', 'http-response']]) {
        const option = el('option', label);
        option.value = value;
        option.selected = (full.type || '') === value;
        typeSelect.append(option);
      }
      const scriptType = controlWrap(_('Script type'), typeSelect, null,
        _('http-request/http-response scripts can rewrite data via $request/$response and $done({headers, body}), like Shadowrocket.'));
      const deviceChecks = el('div', null, 'cm-checks');
      const selectedDevices = new Set((full.device_ids || []).map(String));
      if (!suggestions.allDevices.length)
        deviceChecks.append(el('span', _('No configured devices.'), 'cm-muted'));
      for (const device of suggestions.allDevices) {
        const check = el('input');
        check.type = 'checkbox';
        check.value = String(device.id);
        check.checked = selectedDevices.has(String(device.id));
        const label = el('label', null, 'cm-checkitem');
        label.append(check, el('span', device.name));
        deviceChecks.append(label);
      }
      const deviceIds = controlWrap(_('Devices'), deviceChecks, null,
        _('None selected means all devices.'));
      deviceIds.input = {get value() {
        return Array.from(deviceChecks.querySelectorAll('input:checked')).map(node => node.value).join(', ');
      }};
      const domains = tagField(_('Capture domains'), full.domains || [],
        _('Start typing for suggestions. Press Enter to add; pasting a list splits automatically.'),
        null, flattenDomainSuggestions(suggestions.domainGroups));
      const domainPick = domainPicker(suggestions.domainGroups, domains.input, domains.add);
      const code = field(_('JavaScript'), full.code || '', 'textarea', {wide: true, rows: 16, monospace: true});
      const grid = group('cm-form',
        name.wrap, enabled.wrap, scriptType.wrap, deviceIds.wrap, domains.wrap, domainPick.wrap, code.wrap
      );
      const save = async () => {
        const payload = {
          name: name.input.value,
          enabled: enabled.input.checked,
          device_ids: deviceIds.input.value,
          domains: domains.input.value,
          type: typeSelect.value,
          code: code.input.value
        };
        if (item) {
          payload.script_id = item.id;
          unwrap(await api.updateScript(payload));
        } else {
          unwrap(await api.createScript(payload));
        }
        await show('scripts');
        setNotice(_('Saved.'), 'good');
      };
      page.replaceChildren(
        el('h3', item ? _('Edit script') : _('Add script')),
        paragraph(_('Only syntax is checked. Do not store secrets in scripts.')),
        grid,
        group('cm-actions',
          actionButton(_('Save'), save, 'primary'),
          actionButton(_('Cancel'), async () => show('scripts'))
        )
      );
    }

    function flowDetail(flow) {
      const detail = el('div', null, 'cm-detail');
      const meta = el('dl');
      const addMeta = (label, value) => {
        meta.append(el('dt', label), el('dd', value));
      };
      addMeta('ID', '#' + flow.id);
      addMeta(_('Device'), '#' + flow.device_id);
      addMeta(_('Host'), flow.host || '');
      addMeta(_('Time'), new Date(flow.created_at).toLocaleString());
      addMeta(_('Method'), flow.method || '');
      addMeta(_('Path'), flow.path || '');
      addMeta(_('Status'), String(flow.status));
      addMeta(_('Decrypted'), flow.decrypted ? _('Yes') : _('No'));
      addMeta(_('Fixture'), flow.fixture ? _('Yes') : _('No'));
      detail.append(
        meta,
        el('h4', _('Request headers')),
        el('pre', formatHeaders(flow.request_headers), 'cm-pre'),
        el('h4', _('Request body')),
        el('pre', flow.request_body || '', 'cm-pre'),
        el('h4', _('Response headers')),
        el('pre', formatHeaders(flow.response_headers), 'cm-pre'),
        el('h4', _('Response body')),
        el('pre', flow.response_body || '', 'cm-pre')
      );
      const raw = el('details');
      raw.append(el('summary', _('Raw JSON')), el('pre', JSON.stringify(flow, null, 2), 'cm-pre'));
      detail.append(raw);
      return detail;
    }

    async function renderFlows() {
      const devicesData = await api.listDevices().catch(() => ({devices: []}));
      const deviceChoices = [['', _('All devices')]].concat(
        (Array.isArray(devicesData.devices) ? devicesData.devices : [])
          .map(item => [String(item.id), '#' + item.id + ' ' + item.name]));
      const host = field(_('Exact domain'), flowFilter.host, 'text');
      const deviceId = selectField(_('Device'), deviceChoices, flowFilter.device_id);
      const limit = selectField(_('Limit'), [['50', '50'], ['100', '100'], ['200', '200'], ['500', '500']], flowFilter.limit);
      const search = async () => {
        const deviceText = deviceId.input.value;
        flowFilter.host = host.input.value.trim();
        flowFilter.device_id = deviceText;
        flowFilter.limit = limit.input.value;
        await renderFlowList();
      };
      const filters = group('cm-form cm-filters',
        group('cm-grid', host.wrap, deviceId.wrap, limit.wrap),
        group('cm-actions', actionButton(_('Search'), search, 'primary'))
      );
      page.replaceChildren(el('h3', _('Flow records')), filters);
      await renderFlowList();
    }

    async function renderFlowList() {
      const params = {limit: Number(flowFilter.limit) || 50};
      if (flowFilter.host)
        params.host = flowFilter.host;
      if (flowFilter.device_id)
        params.device_id = Number(flowFilter.device_id);
      const data = unwrap(await api.searchFlows(params));
      const flows = Array.isArray(data.flows) ? data.flows : [];
      const section = el('div');
      if (!writable)
        section.append(paragraph(_('Full flow details (including cookies, headers and bodies) require write permission.'), 'cbi-section-descr cm-readonly'));
      section.append(paragraph(_('Up to 50 recent records, in browser local time.')));
      if (!flows.length) {
        section.append(paragraph(_('No matching records.')));
      } else {
        const list = el('div', null, 'cm-list');
        for (const item of flows) {
          const summary = group('cm-item-head',
            el('strong', '#' + item.id + '  ' + item.host + ' · ' + _('Device') + ' #' + item.device_id),
            el('span', new Date(item.created_at).toLocaleString(), 'cm-meta')
          );
          const meta = paragraph([
            item.method || '',
            item.path || '',
            item.status ? 'HTTP ' + item.status : ''
          ].filter(Boolean).join(' · '), 'cm-meta');
          const row = group('cm-item', summary, meta);
          if (writable) {
            const detailHost = el('div');
            const detailButton = actionButton(_('View details'), async () => {
              if (detailHost.childNodes.length) {
                detailHost.replaceChildren();
                return;
              }
              const full = unwrap(await api.getFlow({flow_id: item.id}));
              detailHost.replaceChildren(flowDetail(full));
            });
            row.append(group('cm-actions', detailButton), detailHost);
          }
          list.append(row);
        }
        section.append(list);
      }
      const old = page.querySelector('.cm-flow-results');
      if (old)
        old.replaceWith(section);
      else {
        section.classList.add('cm-flow-results');
        page.append(section);
      }
      section.classList.add('cm-flow-results');
    }

    async function renderRuns() {
      const scriptsData = await api.listScripts().catch(() => ({scripts: []}));
      const scriptChoices = [['', _('All scripts')]].concat(
        (Array.isArray(scriptsData.scripts) ? scriptsData.scripts : [])
          .map(item => [String(item.id), '#' + item.id + ' ' + item.name]));
      const scriptId = selectField(_('Script'), scriptChoices, runFilter.script_id);
      const limit = selectField(_('Limit'), [['50', '50'], ['100', '100'], ['200', '200'], ['500', '500']], runFilter.limit);
      const search = async () => {
        const scriptText = scriptId.input.value;
        runFilter.script_id = scriptText;
        runFilter.limit = limit.input.value;
        await renderRunList();
      };
      const filters = group('cm-form cm-filters',
        group('cm-grid', scriptId.wrap, limit.wrap),
        group('cm-actions', actionButton(_('Search'), search, 'primary'))
      );
      page.replaceChildren(el('h3', _('Script runs')), filters);
      await renderRunList();
    }

    async function renderRunList() {
      const params = {limit: Number(runFilter.limit) || 50};
      if (runFilter.script_id)
        params.script_id = Number(runFilter.script_id);
      const call = writable ? api.listScriptRunsFull : api.listScriptRuns;
      const data = unwrap(await call(params));
      const runs = Array.isArray(data.runs) ? data.runs : [];
      const section = el('div', null, 'cm-run-results');
      if (!writable)
        section.append(paragraph(_('Script run result and error details require write permission.'), 'cbi-section-descr cm-readonly'));
      section.append(paragraph(_('Up to 50 recent records, in browser local time.')));
      if (!runs.length) {
        section.append(paragraph(_('No matching records.')));
      } else {
        const list = el('div', null, 'cm-list');
        for (const item of runs) {
          const line = group('cm-item-head',
            el('strong', _('Script') + ' #' + item.script_id + ' · ' + _('Record') + ' #' + item.flow_id),
            el('span', new Date(item.created_at).toLocaleString(), 'cm-meta')
          );
          const row = group('cm-item', line,
            group('cm-actions', el('span', item.ok ? _('Success') : _('Failed'), 'cm-badge ' + (item.ok ? 'cm-ok' : 'cm-fail')))
          );
          if (writable) {
            let output = item.result || '';
            if (item.error) {
              row.append(el('h4', _('Error')), el('pre', item.error, 'cm-pre'));
              if (output === item.error)
                output = '';
              else if (output.startsWith(item.error + '\n'))
                output = output.slice(item.error.length + 1);
            }
            const details = el('details');
            details.append(el('summary', _('Result')), el('pre', output || _('No output'), 'cm-pre'));
            row.append(details);
          }
          list.append(row);
        }
        section.append(list);
      }
      const old = page.querySelector('.cm-run-results');
      if (old)
        old.replaceWith(section);
      else
        page.append(section);
    }

    async function show(tab) {
      const generation = ++renderGeneration;
      currentTab = tab;
      statusCards.style.display = tab === 'overview' ? '' : 'none';
      for (const node of tabs.querySelectorAll('[data-tab]')) {
        const active = node.dataset.tab === tab;
        node.classList.toggle('cm-active', active);
        node.setAttribute('aria-selected', active ? 'true' : 'false');
      }
      page.replaceChildren(paragraph(_('Loading…')));
      const status = await loadStatus();
      if (generation !== renderGeneration)
        return;
      displayStatus(status);
      if (tab === 'settings') {
        await renderSettings(status);
        return;
      }
      if (!status.running) {
        page.replaceChildren(paragraph(subtitle.textContent));
        return;
      }
      if (tab === 'overview')
        await renderOverview(status);
      else if (tab === 'devices')
        await renderDevices();
      else if (tab === 'scripts')
        await renderScripts();
      else if (tab === 'flows')
        await renderFlows();
      else if (tab === 'runs')
        await renderRuns();
    }

    const tabLabels = {
      overview: _('Overview'),
      devices: _('Devices'),
      scripts: _('Scripts'),
      flows: _('Flow records'),
      runs: _('Script runs'),
      settings: _('Settings')
    };
    for (const name of Object.keys(tabLabels)) {
      const tabButton = el('button', tabLabels[name], 'btn cbi-button cbi-button-neutral cm-tab');
      tabButton.type = 'button';
      tabButton.dataset.tab = name;
      tabButton.setAttribute('role', 'tab');
      tabButton.setAttribute('aria-selected', name === currentTab ? 'true' : 'false');
      if (name === currentTab)
        tabButton.classList.add('cm-active');
      tabButton.onclick = () => {
        setNotice('');
        show(name).catch(error => setNotice(error.message || String(error), 'fail'));
      };
      tabs.append(tabButton);
    }
    const refresh = actionButton(_('Refresh'), async () => {
      setNotice('');
      await show(currentTab);
    }, 'neutral', {className: 'cm-tab'});
    tabs.append(refresh);

    if (!writable) {
      const banner = rawParagraph(_('Read-only access. You can view status, settings (secrets hidden), device and script lists, and flow/run summaries. Full flow details, script source and editing require write permission.'), 'cbi-section-descr cm-readonly');
      root.insertBefore(banner, message);
    }

    show(currentTab).catch(error => setNotice(error.message || String(error), 'fail'));
    return root;
  },

  handleSave: null,
  handleSaveApply: null,
  handleReset: null
});
