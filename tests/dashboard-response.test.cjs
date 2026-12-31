const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

// The dashboard is a plain embedded page (src/Gnyida.Agent/Dashboard/dashboard.html); exercise the authored code.
const htmlSource = fs.readFileSync(path.join(__dirname, '../src/Gnyida.Agent/Dashboard/dashboard.html'), 'utf8');
function varSource(name) {
  const match = htmlSource.match(new RegExp('var ' + name + ' = \\{[\\s\\S]*?\\n\\};'));
  assert.ok(match, 'Missing dashboard table ' + name);
  return match[0];
}
function sourceOf(name) {
  const match = htmlSource.match(new RegExp('function ' + name + '\\([^)]*\\) \\{[\\s\\S]*?\n\\}'));
  assert.ok(match, 'Missing dashboard function ' + name);
  return match[0];
}
test('Four Internet modes require an authenticated change and start with Unrestricted selected', () => {
  const elements = {}, requests = [];
  const ctx = vm.createContext({document: dashboardDocument(elements), ensureCsrf: cb => cb('signed'),
    apiCall(path, options, cb) { requests.push([path,options]); cb({ok:true}); }});
  vm.runInContext(['changeInternet','renderInternetPreview'].map(sourceOf).join('\n'), ctx);
  ctx.renderInternetPreview(null);
  assert.equal(elements['mode-Unrestricted']['aria-pressed'],'true');
  assert.match(elements['internet-state'].textContent,/unverified/);
  assert.equal(requests.length,0);
  ctx.changeInternet('SomethingElse');
  assert.equal(requests.length,0);
  for (const mode of ['Unrestricted','Balanced','Restricted','Emergency']) {
    assert.ok(htmlSource.includes('id="mode-' + mode + '"'));
    ctx.changeInternet(mode);
    const [url,opts] = requests.at(-1);
    assert.equal(url,'/api/internet/' + mode.toLowerCase());
    assert.equal(opts.method,'POST');
    assert.equal(opts.headers['X-CSRF-Token'],'signed');
    assert.equal(elements['mode-' + mode]['aria-pressed'],'true');
  }
  assert.equal(elements['emergency-launch'].hidden,false);
  ctx.changeInternet('Restore');
  assert.equal(elements['emergency-launch'].hidden,true);
});

function dashboardDocument(elements) {
  return {
    getElementById(id) { return elements[id] ||= { style: {}, value: '', setAttribute(name, value) { this[name] = value; }, focus() {} }; },
    createTextNode(text) { return text; },
    createElement() { return { innerHTML: '', appendChild(text) { this.innerHTML = text.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;'); } }; }
  };
}
function coverageCode() { return ['esc', 'sensorRows', 'renderCoverage', 'renderSensorInventory', 'toggleSensorDetails'].map(sourceOf).join('\n'); }
// The Protections list is redrawn from the same health reply. With no catalogue loaded it only records the reply.
function protectionCode() {
  return 'var PROTECTION_CATALOG = null;\n' + ['protectionState', 'renderProtections'].map(sourceOf).join('\n');
}
// Everything loadStatus needs to reach a verdict: coverage, the icon and label tables, and the verdict helpers.
function statusCode() {
  return coverageCode() + '\n' + protectionCode() + '\n' + ['HERO_ICONS', 'ROW_ICONS', 'SIDE_LABELS'].map(varSource).join('\n') + '\n' +
    ['svgIcon', 'setVerdict', 'technicalState', 'decideVerdict', 'checkRow', 'renderChecks', 'loadStatus'].map(sourceOf).join('\n');
}
// The single verdict shown in the hero and the sidebar: ok | limited | attention | busy | stopped.
function verdictOf(elements) { return ((elements['hero'] && elements['hero'].className) || '').replace('card hero', '').trim(); }

function render(type, data) {
  const container = { innerHTML: '' };
  const document = {
    getElementById: () => container,
    createTextNode: text => text,
    createElement: () => ({
      innerHTML: '',
      appendChild(text) {
        this.innerHTML = text.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
      }
    })
  };
  const context = vm.createContext({ document });
  vm.runInContext(sourceOf('esc') + '\n' + sourceOf('renderEvents'), context);
  context.renderEvents([{ type, data: JSON.stringify({ type, data }) }], 'events');
  return container.innerHTML;
}

test('dashboard JavaScript remains syntactically valid', () => {
  const scripts = [...htmlSource.matchAll(/<script>([\s\S]*?)<\/script>/g)];
  assert.ok(scripts.length > 0);
  for (const script of scripts) new vm.Script(script[1]);
});
for (const status of ['Refused', 'Attempted', 'Failed', 'PartiallyCompleted']) {
  test(status + ' response never receives a success checkmark', () => {
    const html = render('response', {
      ActionTaken: 'KILL', Reason: 'Fixture', Execution: { Status: status, Effects: [] }
    });
    assert.match(html, new RegExp('Response: ' + status));
    assert.doesNotMatch(html, /\u2713/);
  });
}
test('only verified effects receive a checkmark', () => {
  assert.match(render('response_result', { Status: 'Verified', VerifiesRequestedAction: true, Effects: [] }), /\u2713/);
});
test('a verified effect label without a completed requested-action receipt is insufficient', () => {
  assert.doesNotMatch(render('response_result', { Status: 'Verified', VerifiesRequestedAction: false, Effects: [] }), /\u2713/);
});
test('legacy action labels cannot imply verified success', () => {
  const html = render('response', { ActionTaken: 'KILL', Reason: 'Legacy fixture' });
  assert.match(html, /Unverified legacy record/);
  assert.doesNotMatch(html, /\u2713/);
});
test('outcome details remain escaped when rendered', () => {
  const html = render('response_result', {
    Status: 'Failed', Reason: '<img src=x onerror=alert(1)>',
    Effects: [{ Action: 'ProcessTree', Status: 'Failed', Detail: '<script>bad()</script>' }]
  });
  assert.match(html, /&lt;img/);
  assert.match(html, /&lt;script/);
  assert.doesNotMatch(html, /<img|<script/);
});

test('unverified firewall policy never gets an active dashboard badge', () => {
  const elements = {};
  const context = vm.createContext({
    document: dashboardDocument(elements),
    apiCall(endpoint, options, callback) {
      callback(endpoint === '/api/status'
        ? { ok: true, version: '3.2.3', serviceRunning: true, firewallPolicyCompliant: false }
        : { ok: true, monitorsRegistered: 2, monitorsRunning: 2, monitorsUnhealthy: 0, collectionHealthy: 2, collectionUnverified: 0, monitorDetails: [] });
    }
  });
  vm.runInContext(statusCode(), context);
  context.loadStatus();
  assert.equal(verdictOf(elements), 'attention');
  assert.match(elements['hero-title'].textContent, /firewall/i);
  assert.notEqual(elements['side-status-text'].textContent, 'Protected');
});

test('verified offline firewall policy cannot hide missing collection health', () => {
  const elements = {};
  const context = vm.createContext({
    document: dashboardDocument(elements),
    apiCall(endpoint, options, callback) {
      callback(endpoint === '/api/status'
        ? { ok: true, version: '3.2.3', serviceRunning: true, firewallPolicyCompliant: true }
        : { ok: false });
    }
  });
  vm.runInContext(statusCode(), context);
  context.loadStatus();
  assert.equal(verdictOf(elements), 'limited');
  assert.match(elements['hero-body'].textContent, /couldn't report/);
});

function dnsContext(eligible = true) {
  const elements = {
    'dns-adapter': { value: '0' }, 'dns-profile': { value: 'Quad9' }, 'dns-transaction': { value: 'snapshot' }, 'dns-recovery-transaction': { value: 'snapshot' }
  };
  const calls = [];
  const context = vm.createContext({
    document: dashboardDocument(elements),
    dnsInspection: {
      Adapters: [{ Id: 'adapter', Name: 'Fixture', Eligible: eligible, Fingerprint: 'preview' }],
      Profiles: [{ Name: 'Quad9', Ipv4: '9.9.9.9', Ipv6: '2620:fe::fe' }],
      Transactions: [{ Id: 'snapshot', PreviousIpv4: '', PreviousIpv6: '' }]
    },
    confirm(message) { calls.push({ confirmation: message }); return true; },
    ensureCsrf(callback) { callback('csrf-fixture'); },
    apiCall(endpoint, options) { calls.push({ endpoint, options }); }
  });
  vm.runInContext(sourceOf('approveDnsRepair'), context);
  return { context, calls, elements };
}

test('DNS repair approval carries the inspected fingerprint and concrete resolver choice', () => {
  const { context, calls } = dnsContext();
  context.approveDnsRepair(false);
  assert.match(calls[0].confirmation, /9\.9\.9\.9/);
  assert.equal(calls[1].endpoint, '/api/dns/repair');
  assert.equal(calls[1].options.headers['X-CSRF-Token'], 'csrf-fixture');
  assert.deepEqual(JSON.parse(calls[1].options.body), {
    AdapterId: 'adapter', Profile: 'Quad9', ExpectedFingerprint: 'preview', TransactionId: ''
  });
});

test('ineligible adapters cannot request DNS repair from the dashboard', () => {
  const { context, calls } = dnsContext(false);
  context.approveDnsRepair(false);
  assert.equal(calls.length, 0);
});

test('DNS restoration identifies the snapshot and displays automatic configuration explicitly', () => {
  const { context, calls } = dnsContext();
  context.approveDnsRepair(true);
  assert.match(calls[0].confirmation, /automatic\/DHCP/);
  assert.equal(calls[1].endpoint, '/api/dns/restore');
  assert.equal(JSON.parse(calls[1].options.body).TransactionId, 'snapshot');
});


test('interrupted DNS recovery previews the original settings and uses its own approved operation', () => {
  const { context, calls } = dnsContext();
  context.approveDnsRepair(false, true);
  assert.match(calls[0].confirmation, /Recover the interrupted operation/);
  assert.match(calls[0].confirmation, /automatic\/DHCP/);
  assert.equal(calls[1].endpoint, '/api/dns/recover');
  assert.equal(calls[1].options.headers['X-CSRF-Token'], 'csrf-fixture');
  assert.equal(JSON.parse(calls[1].options.body).TransactionId, 'snapshot');
});


test('pending DNS operations block new repairs and expose only recoverable snapshots', () => {
  const { context, elements } = dnsContext();
  context.esc = String;
  context.dnsInspection.Transactions = [{ Id: 'pending', AdapterId: 'adapter', Phase: 'Prepared', RecoveryAvailable: true }];
  vm.runInContext(sourceOf('showDnsAdapter'), context);
  context.showDnsAdapter();
  assert.equal(elements['dns-repair'].disabled, true);
  assert.equal(elements['dns-restore'].disabled, true);
  assert.equal(elements['dns-recover'].disabled, false);
  assert.match(elements['dns-detail'].textContent, /Interrupted transaction/);
  assert.doesNotMatch(elements['dns-detail'].textContent, /preview/);
  context.dnsInspection.Transactions[0].RecoveryAvailable = false;
  context.showDnsAdapter();
  assert.equal(elements['dns-recover'].disabled, true);
});

function auditContext() {
  const elements = {};
  const context = vm.createContext({
    document: {
      getElementById(id) { return elements[id] ||= {}; },
      createTextNode(text) { return text; },
      createElement() { return { innerHTML: '', appendChild(text) {
        this.innerHTML = text.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
      } }; }
    }, latestSecurityAudit: null
  });
  vm.runInContext(sourceOf('esc') + '\n' + sourceOf('renderSecurityAudit'), context);
  return { context, elements };
}

test('missing audit coverage is unknown and cannot be downloaded as a current report', () => {
  const { context, elements } = auditContext();
  context.renderSecurityAudit(null);
  assert.match(elements['security-audit'].innerHTML, /coverage unknown/);
  assert.equal(elements['audit-download'].disabled, true);
  assert.equal(context.latestSecurityAudit, null);
});

test('configuration read-back is distinguished from observed active runtime protection', () => {
  const { context, elements } = auditContext();
  context.renderSecurityAudit({ Hardening: [
    { Name: 'PPL', State: 'Configured', Detail: 'Runtime enforcement not verified.' },
    { Name: 'Defender', State: 'ObservedActive', Detail: 'Snapshot.' },
    { Name: 'Unknown provider', State: 'InventedSuccess', Detail: '' }
  ] });
  const html = elements['security-audit'].innerHTML;
  assert.match(html, /PPL: Configuration matches baseline/);
  assert.match(html, /Defender: Active at collection time/);
  assert.match(html, /Unknown provider: Unknown/);
  assert.match(html, /Runtime enforcement not verified/);
});

test('audit renders untrusted event fields as escaped text', () => {
  const { context, elements } = auditContext();
  context.renderSecurityAudit({ History: [{ Name: '<img src=x>', State: 'Partial',
    Detail: '<script>bad()</script>', Items: [{ Account: '<iframe>', Subject: '<img>', Kind: '<b>' }] }] });
  const html = elements['security-audit'].innerHTML;
  assert.doesNotMatch(html, /<img|<script|<iframe|<b>/);
  assert.match(html, /&lt;iframe/);
  assert.match(html, /Partial/);
});

test('empty available event history does not claim no activity occurred', () => {
  const { context, elements } = auditContext();
  context.renderSecurityAudit({ History: [{ Name: 'Logons', State: 'Available', Items: [] }] });
  assert.match(elements['security-audit'].innerHTML, /does not establish that no activity occurred/);
  assert.doesNotMatch(elements['security-audit'].innerHTML, /System appears clean/);
});

test('audit caps rendered history while keeping all collected records in download data', () => {
  const { context, elements } = auditContext();
  const report = { History: [{ Name: 'Logons', State: 'Partial', Items:
    Array.from({ length: 60 }, (_, i) => ({ Kind: 'Logon', Subject: 'Account-' + i })) }] };
  context.renderSecurityAudit(report);
  assert.match(elements['security-audit'].innerHTML, /Showing 50 of 60/);
  assert.doesNotMatch(elements['security-audit'].innerHTML, /Account-59/);
  assert.equal(context.latestSecurityAudit.History[0].Items.length, 60);
  assert.equal(elements['audit-download'].disabled, false);
});

test('incomplete scan cannot display a completed status or a clean-system verdict', () => {
  const { context, elements } = auditContext();
  context.scanPolling = null;
  context.apiCall = (url, options, callback) => callback({ ok: true, status: 'completed', result: {
    Completed: false, Error: 'Scan cancelled', Findings: []
  } });
  context.clearInterval = () => {};
  for (const id of ['scan-progress', 'scan-bar']) elements[id] = { style: {} };
  vm.runInContext(sourceOf('checkScanStatus'), context);
  context.checkScanStatus();
  assert.equal(elements['sc-status'].textContent, 'Incomplete');
  assert.equal(elements['sc-status'].className, 'card-value warning');
  assert.doesNotMatch(elements['scan-findings'].innerHTML, /System appears clean/);
  assert.equal(elements['audit-download'].disabled, true);
});

function renderSensorHealth(health) {
  const elements = {};
  const context = vm.createContext({
    document: dashboardDocument(elements),
    apiCall(endpoint, options, callback) {
      callback(endpoint === '/api/status'
        ? { ok: true, version: '3.3.6', serviceRunning: true, firewallPolicyCompliant: true }
        : { ok: true, monitorsRegistered: 136, monitorsRunning: 134, startupTasksCompleted: 2,
          monitorsDisabled: 0, collectionHealthy: 4, collectionUnverified: 130, ...health });
    }
  });
  vm.runInContext(statusCode(), context);
  context.loadStatus();
  return elements;
}

test('a running worker with a failed collector keeps the main warning visible', () => {
  const elements = renderSensorHealth({
    monitorsUnhealthy: 1,
    monitorDetails: [{ name: 'DnsQueryMonitor', state: 'Running', reason: null,
      collection: { State: 'Failed', Error: '<script>Channel denied</script>' } }]
  });
  assert.equal(verdictOf(elements), 'attention');
  assert.match(elements['hero-title'].textContent, /needs attention/);
  assert.match(elements['hero'].title, /134\/136 running/);
  assert.match(elements['health-coverage-summary'].textContent, /task details returned/);
  assert.match(elements['ov-checks'].innerHTML, /1 feature stopped working/);
  assert.match(elements['ov-monitor-details'].innerHTML, /Channel denied/);
  assert.doesNotMatch(elements['ov-monitor-details'].innerHTML, /<script>/);
});

test('unverified collection cannot display fully active protection', () => {
  const elements = renderSensorHealth({ monitorsUnhealthy: 0, monitorDetails: [] });
  assert.equal(verdictOf(elements), 'limited');
  assert.notEqual(elements['side-status-text'].textContent, 'Protected');
  assert.match(elements['ov-checks'].innerHTML, /130 can't confirm/);
});

test('late status replies cannot erase a newer collector failure', () => {
  const pending = [];
  const elements = {};
  const context = vm.createContext({
    document: dashboardDocument(elements),
    apiCall(endpoint, options, callback) { pending.push({ endpoint, callback }); }
  });
  vm.runInContext(statusCode(), context);
  context.loadStatus();
  context.loadStatus();
  assert.deepEqual(pending.map(x => x.endpoint), ['/api/status', '/api/status']);
  const active = { ok: true, version: 'fixture', serviceRunning: true, firewallPolicyCompliant: true };
  pending[1].callback(active);
  pending[2].callback({ ok: true, monitorsRegistered: 136, monitorsRunning: 134,
    monitorsUnhealthy: 1, monitorDetails: [] });
  pending[0].callback(active);
  assert.equal(pending.length, 3, 'the stale status reply must not start its own health request');
  assert.equal(verdictOf(elements), 'attention');
});


test('audit distinguishes contextual, configured-inactive and unsupported protection', () => {
  const { context, elements } = auditContext();
  context.renderSecurityAudit({ Hardening: [
    { Name: 'Credential Guard', State: 'ContextDependent', Detail: 'Domain secrets; excludes browser cookies.' },
    { Name: 'Memory Integrity', State: 'ConfiguredNotRunning', Detail: 'Not active.' },
    { Name: 'Provider', State: 'Unsupported', Detail: 'Unavailable.' }
  ] });
  const html = elements['security-audit'].innerHTML;
  assert.match(html, /Credential Guard: Depends on domain credential use/);
  assert.match(html, /Memory Integrity: Configured, not running/);
  assert.match(html, /Provider: Not supported by this Windows provider/);
  assert.match(html, /excludes browser cookies/);
  assert.doesNotMatch(html, /Active at collection time/);
});


test('Overview cannot expand a native unsupported details element into the full roster', () => {
  assert.doesNotMatch(htmlSource, /<details|<summary/);
  const overview = htmlSource.split('id="page-overview"')[1].split('<!-- EVENTS -->')[0];
  assert.doesNotMatch(overview, /ov-monitor-details/);
  assert.match(htmlSource, /id="sensor-details" style="display:none"/);
  // CSS grid was banned only because of the IE11 WebBrowser fallback. That fallback is gone: without WebView2 the
  // window explains what to install instead of rendering this page in IE11.
  const form = fs.readFileSync(path.join(__dirname, '../src/Gnyida.Agent/AgentDashboardForm.cs'), 'utf8');
  assert.doesNotMatch(form, /new WebBrowser\b/);
});

function coverageFixture() {
  const elements = {}, context = vm.createContext({ document: dashboardDocument(elements) });
  vm.runInContext(coverageCode(), context);
  const monitors = Array.from({ length: 128 }, (_, i) => ({ name: 'LegacySensor' + i, state: 'Running', taskAlive: true, collection: { State: 'Unsupported', Scope: 'No collection progress contract.' } }));
  monitors.push({ name: 'FileVerdictScanner', state: 'Running', collection: { State: 'Failed', Error: '<script>scan pending</script>' } });
  monitors.push({ name: 'EtwSessionGuard', state: 'Running', collection: { State: 'Failed', Error: 'Access denied' } });
  monitors.push({ name: 'DnsQueryMonitor', state: 'Running', collection: { State: 'Healthy' } });
  context.renderCoverage({ monitorDetails: monitors, monitorsUnhealthy: 2, etwHealth: { NativeEventsLost: 616072, DispatchDrops: 0 } });
  return { context, elements, monitors };
}

test('large roster separates confirmed task liveness from collection checks', () => {
  const { context, elements } = coverageFixture();
  const html = elements['ov-attention'].innerHTML;
  assert.match(html, /File scanning/);
  assert.match(html, /Windows event collection/);
  assert.doesNotMatch(html, /LegacySensor/);
  assert.match(html, /616072 native events/);
  assert.match(elements['health-coverage-summary'].textContent, /128 task running \(heartbeat confirmed\)/);
  assert.equal(context.renderCoverage.counts.unverified, 0);
  assert.equal(context.renderCoverage.counts['task-running'], 128);
  assert.doesNotMatch(html, /<script>/);
});

test('sensor inventory filters and searches the complete roster without dropping unknown states', () => {
  const { context, elements } = coverageFixture();
  assert.match(elements['sensor-result-count'].textContent, /131 of 131/);
  assert.match(elements['ov-monitor-details'].innerHTML, /Task running/);
  elements['sensor-filter'].value = 'task-running'; context.renderSensorInventory();
  assert.match(elements['sensor-result-count'].textContent, /128 of 131/);
  elements['sensor-filter'].value = 'all'; context.renderSensorInventory();
  elements['sensor-search'].value = 'unsupported'; context.renderSensorInventory();
  assert.match(elements['sensor-result-count'].textContent, /128 of 131/);
  elements['sensor-search'].value = '';
  elements['sensor-filter'].value = 'attention'; context.renderSensorInventory();
  assert.match(elements['sensor-result-count'].textContent, /2 of 131/);
  assert.doesNotMatch(elements['ov-monitor-details'].innerHTML, /LegacySensor/);
  elements['sensor-search'].value = 'access denied'; context.renderSensorInventory();
  assert.match(elements['sensor-result-count'].textContent, /1 of 131/);
  elements['sensor-search'].value = 'absent'; context.renderSensorInventory();
  assert.match(elements['ov-monitor-details'].innerHTML, /No sensors match/);
});

test('explicit sensor disclosure works without browser details support', () => {
  const { context, elements } = coverageFixture();
  context.document.getElementById('sensor-details').style.display = 'none';
  context.toggleSensorDetails();
  assert.equal(elements['sensor-details'].style.display, 'block');
  assert.equal(elements['sensor-toggle']['aria-expanded'], 'true');
  context.renderCoverage({ monitorDetails: [], monitorsUnhealthy: 1 });
  assert.equal(elements['sensor-details'].style.display, 'block');
  context.toggleSensorDetails();
  assert.equal(elements['sensor-details'].style.display, 'none');
});


test('a successful service reply cannot show active coverage before health arrives', () => {
  const elements = {}, pending = [];
  const context = vm.createContext({ document: dashboardDocument(elements), apiCall(url, options, callback) { pending.push(callback); } });
  vm.runInContext(statusCode(), context);
  context.loadStatus();
  pending[0]({ ok: true, version: 'fixture', serviceRunning: true, firewallPolicyCompliant: true });
  assert.notEqual(verdictOf(elements), 'ok');
  // Nothing is written until health arrives, so the sidebar keeps its initial 'Checking...' label.
  assert.notEqual((elements['side-status-text'] || {}).textContent, 'Protected');
});

test('unsupported collection contract does not hold a live monitor at Limited', () => {
  const elements = {}, context = vm.createContext({ document: dashboardDocument(elements) });
  vm.runInContext(statusCode(), context);
  context.renderCoverage({
    monitorDetails: [{ name: 'LegacySensor', state: 'Running', taskAlive: true, collection: { State: 'Unsupported' } }],
    monitorsUnhealthy: 0, collectionUnverified: 0
  });
  context.loadStatus = undefined;
  const verdict = context.decideVerdict(
    { ok: true, serviceState: 'Running', serviceRunning: true, ipcReachable: true, firewallPolicyCompliant: true },
    { ok: true, monitorsUnhealthy: 0, collectionUnverified: 0, monitorsLivenessConfirmed: 1, monitorDetails: [] });
  assert.equal(verdict.state, 'ok');
});

test('declared collection check that has not succeeded remains Limited', () => {
  const elements = {}, context = vm.createContext({ document: dashboardDocument(elements) });
  vm.runInContext(statusCode(), context);
  context.renderCoverage({
    monitorDetails: [{ name: 'ProgressSensor', state: 'Running', taskAlive: true, collection: { State: 'Unknown' } }],
    monitorsUnhealthy: 0, collectionUnverified: 1
  });
  const verdict = context.decideVerdict(
    { ok: true, serviceState: 'Running', serviceRunning: true, ipcReachable: true, firewallPolicyCompliant: true },
    { ok: true, monitorsUnhealthy: 0, collectionUnverified: 1, monitorDetails: [] });
  assert.equal(verdict.state, 'limited');
});

test('explicitly checked coverage can become active but unverified coverage stays amber', () => {
  const active = renderSensorHealth({ collectionHealthy: 1, collectionUnverified: 0, monitorsUnhealthy: 0, monitorDetails: [] });
  assert.equal(verdictOf(active), 'ok');
  assert.equal(active['side-status-text'].textContent, 'Protected');
  const unknown = renderSensorHealth({ collectionUnverified: 128, monitorsUnhealthy: 0, monitorDetails: [] });
  assert.equal(verdictOf(unknown), 'limited');
});

test('ETW lane losses remain distinct from filtering and coalescing in metrics', () => {
  const elements = {};
  const context = vm.createContext({
    document: dashboardDocument(elements),
    apiCall(url, options, callback) {
      callback({ ok: true, ops: { Etw: {
        DispatchDrops: 41, DispatchLaneDrops: { ProcessImage: 2, File: 39, Registry: 0, Other: 0 },
        EventsFiltered: 800, RegistryHintsCoalesced: 900
      }, ProductVersion: 'fixture', OutboundAudit: {Status:'Preview', Report:{
        BrowserEvidence:[{Product:'<test>', Version:'1'}], TimeCandidates:['192.0.2.3'], Blockers:[],
        ExistingAllows:4, ExistingBlocks:2
      }} } });
    }
  });
  vm.runInContext(sourceOf('esc') + '\n' + sourceOf('lossCheck') + '\n' + sourceOf('renderInternetPreview') + '\n' + sourceOf('loadOps'), context);
  context.loadOps();
  const html = elements['ops-grid'].innerHTML;
  assert.ok(html.includes('Outbound verification') && html.includes('192.0.2.3'));
  assert.ok(html.includes('&lt;test&gt;') && !html.includes('<test>'));
  for (const [label, value] of [ ['ETW dispatch drops', 41], ['ETW process/image lane drops', 2],
    ['ETW file lane drops', 39], ['ETW unused event IDs filtered', 800], ['ETW registry hints coalesced', 900] ]) {
    assert.ok(html.includes(label + '</div><div class="metric-value">' + value));
  }
  assert.ok(html.indexOf('ETW collection') < html.indexOf('<h3>Product</h3>'));
});

test('IPC failure distinguishes running, starting, unknown and explicitly stopped services', () => {
  for (const [state, verdict, title] of [
    ['NotResponding', 'attention', /isn't responding/],
    ['Starting', 'busy', /starting/],
    ['Unknown', 'attention', /isn't responding/],
    ['Stopped', 'stopped', /isn't running/]
  ]) {
    const elements = {};
    const context = vm.createContext({ document: dashboardDocument(elements),
      apiCall(url, options, callback) { callback(url === '/api/status'
        ? { ok: true, version: 'fixture', serviceRunning: false, ipcReachable: false, serviceState: state }
        : { ok: false }); }
    });
    vm.runInContext(statusCode(), context);
    context.loadStatus();
    assert.equal(verdictOf(elements), verdict, state);
    assert.match(elements['hero-title'].textContent, title, state);
    assert.notEqual(elements['side-status-text'].textContent, 'Protected', state);
  }
});

test('unexpected privacy overlays show high-priority review without claiming compromise or a kill', () => {
  const html = render('detection', { RuleName: 'Clickjacking: Suspicious Overlay Window', ProcessName: 'example', ProcessId: 42,
    Metadata: { PrivacyActivity: 'true', ReviewPriority: 'High', UserInitiated: 'Unknown' } });
  assert.match(html, /High-priority review/);
  assert.match(html, /Tier2 observation; no response authorized/);
  assert.doesNotMatch(html, /\u2713|unauthorized recording|malware confirmed/);
});

test('delete-pending file containment cannot be rendered as verified neutralization', () => {
  const html = render('file_policy', { Status: 'PartiallyCompleted', Target: 'fixture.bin',
    Detail: 'Encrypted recovery copy saved; original file object marked delete-pending.' });
  assert.match(html, /Known-malware file containment: PartiallyCompleted/);
  assert.match(html, /delete-pending/);
  assert.doesNotMatch(html, /\u2713|responseVerified|neutralized/);
});

test('activity links are bounded and response status needs verification', () => {
  const group = vm.runInNewContext(sourceOf('activityGroups') + '\nactivityGroups');
  const event = (minute, pid, parent, verified) => JSON.stringify({
    type: 'response', timestamp: new Date(minute * 60000).toISOString(),
    data: { ProcessId:pid, Metadata:{ParentProcessId:parent},
      Execution:{ Status:'Verified', VerifiesRequestedAction:verified } }
  });
  const result = group(['bad',event(9,1,0,false),event(1,2,1,true),event(0,1,0,false)]);
  assert.equal(result.length, 2);
  assert.equal(result[1].length, 2);
  assert.equal(result[1][0].verified, false);
  assert.equal(result[1][1].verified, true);
});

test('loss counters distinguish gaps, resets and increases', () => {
  const check = vm.runInNewContext(sourceOf('lossCheck') + '\nlossCheck');
  const result = check({TelemetryDropped:4, Etw:{NativeEventsLost:1}}, [1,9]);
  assert.match(result.message, /queue drops \+3/);
  assert.match(result.message, /native events lost total 1/);
  assert.match(result.message, /dispatch drops unknown/);
});

test('embedded dashboard executable scripts parse together', () => {
  new vm.Script(Array.from(htmlSource.matchAll(/<script>([\s\S]*?)<\/script>/g), m => m[1]).join('\n'));
});

test('a reused PID cannot join an earlier lifetime through a shared parent', () => {
  const group = vm.runInNewContext(sourceOf('activityGroups') + '\nactivityGroups');
  const event = (pid, parent, created) => ({
    type:'detection', timestamp:'2026-01-01T00:00:00Z',
    data:{ProcessId:pid, ProcessName:'example', Metadata:{ParentPid:parent, ProcessCreationTime:created}}
  });
  const result = group([event(7,0,'1'), event(8,7,'133700000000000001'), event(8,7,'133700000000000002')]);
  assert.equal(result.length, 2);
});

test('recovery commands use the CSRF header and only a selected version', () => {
  const elements = {'version-list':{value:'abc'}};
  const calls = [];
  const ctx = vm.createContext({document:dashboardDocument(elements), clearTimeout,
    ensureCsrf: cb => cb('nonce'), apiCall: (url, opts) => calls.push({url,opts})});
  vm.runInContext(sourceOf('versionRequest'), ctx);
  ctx.versionRequest('recover');
  assert.equal(calls[0].opts.method,'POST');
  assert.equal(calls[0].opts.headers['X-CSRF-Token'],'nonce');
  assert.equal(calls[0].url,'/api/document-versions?command=recover&id=abc');
});

test('Tools > Diagnostics loads recovery and metrics, Activity loads incident history', () => {
  const pages = Array.from(htmlSource.matchAll(/class="page(?: active)?" id="(page-[^"]+)"/g), m => ({id:m[1]}));
  const calls = [];
  const ctx = vm.createContext({document:{getElementsByClassName: name => name === 'page' ? pages : []}});
  for (const name of ['loadEventHistory','loadQuarantine','refreshDiagnostics','loadOps','versionRequest']) {
    ctx[name] = () => calls.push(name);
  }
  vm.runInContext(htmlSource.slice(htmlSource.indexOf('var TOOL_PAGES ='),htmlSource.indexOf('function openDefenderOffline')),ctx);
  ctx.selectTool('diag');
  assert.ok(pages.find(p => p.id === 'page-ops').className.includes('active'));
  assert.deepEqual(calls,['refreshDiagnostics','loadOps','versionRequest']);
  ctx.showPages(htmlSource.match(/data-page="activity" data-pages="([^"]+)"/)[1].split(' '));
  assert.ok(pages.find(p => p.id === 'page-events').className.includes('active'));
  assert.ok(calls.includes('loadEventHistory'));
});

test('authentication observations show escaped evidence instead of the SYSTEM placeholder', () => {
  const html = render('detection', {
    RuleName: 'Distributed sign-in failures', ProcessName: 'SYSTEM', ProcessId: 0,
    Metadata: { AuthenticationObservation: 'true' }, Evidence: '12 failures from 5 addresses <review>'
  });
  assert.match(html, /Log only\. 12 failures from 5 addresses &lt;review&gt;/);
  assert.doesNotMatch(html, /PID 0|<review>/);
});

test('inbound port observations display counts without claiming a response', () => {
  const html = render('detection', {
    RuleName: 'Recon: Multi-source inbound port activity', ProcessName: 'SYSTEM', ProcessId: 0,
    Metadata: { PortObservation: 'true' }, Evidence: 'Firewall drops covered 32 local ports.'
  });
  assert.match(html, /Log only\. Firewall drops covered 32 local ports/);
  assert.doesNotMatch(html, /PID 0|Verified/);
});

test('coverage readers distinguish optional inputs, incomplete reads and evidence', () => {
  const context = vm.createContext({});
  vm.runInContext(sourceOf('protectionState'), context);
  assert.equal(context.protectionState({ group: 'checked', scope: 'Standby: no IIS logs.' }, true).kind, 'standby');
  assert.equal(context.protectionState({ group: 'attention', reason: 'Limited: truncated log' }, true).label, 'Limited');
  const html = render('detection', {
    RuleName: 'Local adapter in promiscuous mode', ProcessName: 'SYSTEM', ProcessId: 0,
    Metadata: { CoverageObservation: 'true' }, Evidence: 'Physical interface index 7 <review>'
  });
  assert.match(html, /Log only\. Physical interface index 7 &lt;review&gt;/);
  assert.doesNotMatch(html, /PID 0|Verified|<review>/);
});

test('collector retries need attention while an idle collector waits for data', () => {
  const ctx = vm.createContext({});
  vm.runInContext(sourceOf('sensorRows') + '\n' + sourceOf('protectionState'), ctx);
  const rows = ctx.sensorRows({ monitorDetails: [
    { name: 'ForwardedSignInMonitor', state: 'Running', collection: { State: 'Failed', Error: 'Limited: 1 of 2 sources retrying' } },
    { name: 'ForwardedSignInMonitor', state: 'Running', collection: { State: 'Healthy', Scope: 'Standby: no input' } }
  ] });
  assert.equal(ctx.protectionState(rows[0], true).label, 'Limited');
  assert.equal(ctx.protectionState(rows[1], true).label, 'Waiting for data');
  assert.match(htmlSource, /id="pr-offline"[^]*?limited, stopped, failed or turned off/);
});
