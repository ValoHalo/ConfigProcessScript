#!/usr/bin/env node
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const YAML = require('yaml');
const { loadScript } = require('./lib/loader');
const { fixtures, freePort } = require('./lib/network-fixtures');
const { cleanProxyEnvironment } = require('./lib/bettbox-core');

async function runCase(binary, options, mode) {
  const enabledApplications = mode === 'optional';
  const directory = path.resolve('.test-runtime', 'rule-routing-' + crypto.randomUUID());
  fs.mkdirSync(directory, { recursive: true });
  const fx = await fixtures();
  let fixturesClosed = false;
  try {
  const allCases = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures/routing-cases.json'), 'utf8'));
  const cases = enabledApplications ? allCases.filter(item => item.enabledPolicy).map(item => ({ ...item, expectedPolicy: item.enabledPolicy, expectedRule: item.enabledRule })) : allCases.filter(item => mode === 'ip' ? item.ip : item.domain);
  if (enabledApplications) cases.push(allCases.find(item => item.domain === 'unlisted-fcm-port-7f180e9f.com'));
  const api = loadScript('Script/mihomoScript.js');
  Object.assign(api.ruleOptionsEnable, options);
  const cfg = api.main(fx.subscription());
  assert.equal(cfg.hosts['cn.bing.com'], undefined);
  assert.equal(cfg['rule-providers'].twitter_ip.behavior, 'ipcidr');
  for (const id of ['safe', 'download', 'safe_ip']) assert.equal(cfg['rule-providers'][id], undefined);
  cfg['proxy-providers']['节点']['health-check'].enable = false;
  if (mode === 'ip') {
    // Observe the direct group on a public IP without sending any packets to it.
    const relay = { ...fx.subscription().proxies[0], name: 'Direct IP test relay' };
    cfg.proxies.push(relay);
    const group = cfg['proxy-groups'].find(g => g.name === '直接连接');
    group.proxies = [relay.name];
    group['default-selected'] = relay.name;
  }
  if (mode === 'default') {
    // Check every declared direct host and the base and a child for each suffix.
    // The public destination is never contacted; all names resolve to the fixture.
    const seen = new Set(cases.map(item => item.domain));
    for (const entry of cfg['rule-providers']['personal-direct'].payload) {
      const suffix = entry.startsWith('+.'), name = suffix ? entry.slice(2) : entry;
      for (const host of suffix ? [name, 'routing-fixture.' + name] : [name]) {
        if (seen.has(host)) continue;
        seen.add(host);
        const expectedRule = cfg.rules.find(rule => rule.endsWith(',直接连接') &&
          (rule === 'DOMAIN,' + host + ',直接连接' || (rule.startsWith('DOMAIN-SUFFIX,') &&
            (host === rule.split(',')[1] || host.endsWith('.' + rule.split(',')[1])))));
        assert(expectedRule, host + ': missing direct routing rule');
        cases.push({ domain: host, expectedPolicy: '直接连接', expectedExit: 'DIRECT', expectedRule });
      }
    }
  }
  if (mode !== 'ip') {
    // Exercise domain priority over the real FCM fallback without binding a
    // system service port: every request uses this isolated fixture port.
    assert(cfg.rules.includes('DST-PORT,5228-5230,FCM'));
    cfg.rules = cfg.rules.map(rule => rule === 'DST-PORT,5228-5230,FCM' ? 'DST-PORT,' + fx.origin.port + ',FCM' : rule);
  }
  const sources = JSON.parse(fs.readFileSync('config/rule-sources.json', 'utf8')).rulesets;
  fs.mkdirSync(path.join(directory, 'rules'), { recursive: true });
  // Load all generated sets, including optional services, into the real decoder.
  for (const [id, item] of Object.entries(sources)) {
    const file = path.join(directory, 'rules', id + '.mrs');
    fs.copyFileSync(path.resolve('Rules/generated', item.behavior, id + '.mrs'), file);
    cfg['rule-providers'][id] = { type: 'file', behavior: item.behavior, format: 'mrs', path: file };
  }
  const port = await freePort(), controller = await freePort(), secret = crypto.randomUUID();
  Object.assign(cfg, { 'mixed-port': port, 'allow-lan': false, 'bind-address': '127.0.0.1', 'external-controller': '127.0.0.1:' + controller, secret, tun: { enable: false }, ntp: { enable: false }, 'external-ui': '', 'external-ui-url': '', ipv6: false });
  cfg.dns = { enable: true, ipv6: false, 'use-hosts': true, nameserver: ['127.0.0.1:' + fx.udpPort] };
  for (const item of cases) if (item.domain) cfg.hosts[item.domain] = '127.0.0.1';
  for (const group of cfg['proxy-groups']) { group.interval = 0; group.lazy = true; }
  fs.writeFileSync(path.join(directory, 'config.yaml'), YAML.stringify(cfg));
  let child, logs = '';
  const results = [];
  let completed = false;
  const control = (route, method = 'GET', body) => new Promise((resolve, reject) => {
    const request = http.request({ hostname: '127.0.0.1', port: controller, path: route, method, headers: { Authorization: 'Bearer ' + secret, 'Content-Type': 'application/json' }, agent: false }, response => {
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.on('end', () => {
        if (response.statusCode >= 400) return reject(new Error('Controller HTTP ' + response.statusCode));
        try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : null); } catch (error) { reject(error); }
      });
    });
    request.on('error', reject);
    request.setTimeout(2000, () => request.destroy(new Error('Controller timeout')));
    request.end(body === undefined ? undefined : JSON.stringify(body));
  });
  try {
    child = spawn(binary, ['-d', directory, '-f', path.join(directory, 'config.yaml')], { windowsHide: true, env: cleanProxyEnvironment(), stdio: ['ignore', 'pipe', 'pipe'] });
    let launchError;
    child.on('error', error => { launchError = error; });
    for (const stream of [child.stdout, child.stderr]) stream.on('data', chunk => { logs = (logs + chunk).slice(-80000); });
    let ready = false;
    for (let attempt = 0; attempt < 60; attempt++) {
      if (launchError) throw launchError;
      if (child.exitCode !== null) throw new Error('Mihomo exited: ' + logs.slice(-1500));
      try { await control('/version'); ready = true; break; } catch { await new Promise(resolve => setTimeout(resolve, 100)); }
    }
    if (!ready) throw new Error('Mihomo did not start: ' + logs.slice(-1500));
    for (const [group, node] of Object.entries({ 代理连接: 'US 01', GOOGLE: 'HK 01', AI: 'US 02', Media: 'JP 01' })) {
      await control('/proxies/' + encodeURIComponent(group), 'PUT', { name: node });
    }
    // Providers initialize asynchronously; require the complete set before requests.
    let providers;
    for (let attempt = 0; attempt < 60; attempt++) {
      providers = (await control('/providers/rules')).providers;
      if (Object.keys(sources).every(id => providers[id]?.ruleCount > 0)) break;
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    assert(Object.keys(sources).every(id => providers[id]?.ruleCount > 0), 'All generated MRS sets must decode');
    const manifest = JSON.parse(fs.readFileSync('Rules/generated/manifest.json', 'utf8'));
    for (const id of ['ai', 'proxy-lite', 'proxy@direct', 'twitter_ip']) {
      assert.equal(providers[id].ruleCount, manifest.rulesets[id].count, id + ': compiled and published counts differ');
    }
    for (const item of cases) {
      const target = item.domain || item.ip;
      let request, response;
      try {
        await new Promise((resolve, reject) => {
          request = http.get({ hostname: '127.0.0.1', port, path: `http://${target}:${fx.origin.port}/hold`, headers: { Host: target + ':' + fx.origin.port }, agent: false }, result => {
            response = result;
            response.on('error', () => {});
            response.once('data', () => resolve());
            response.resume();
          });
          request.on('error', reject);
          request.setTimeout(4000, () => request.destroy(new Error('Route request timed out')));
        });
        const active = await control('/connections');
        const connection = active.connections.find(c => item.domain ? c.metadata.host === item.domain : c.metadata.destinationIP === item.ip);
        assert(connection, target + ': connection metadata missing');
        assert(connection.chains.includes(item.expectedPolicy), `${target}: expected ${item.expectedPolicy}, got ${connection.chains.join(' -> ')}`);
        if (item.expectedExit) assert.equal(connection.chains[0], item.expectedExit, target + ': outbound');
        const parts = item.expectedRule.split(',');
        const expectedType = { 'RULE-SET': 'RuleSet', 'DOMAIN': 'Domain', 'DOMAIN-SUFFIX': 'DomainSuffix', 'SUB-RULE': 'SubRules', 'DST-PORT': 'DstPort' }[parts[0]];
        const expectedPayload = parts[0] === 'SUB-RULE' ? item.expectedRule.slice(9, item.expectedRule.lastIndexOf(',')) : parts[0] === 'DST-PORT' ? String(fx.origin.port) : parts[1];
        assert.equal(connection.rule, expectedType, target + ': rule type');
        assert.equal(connection.rulePayload, expectedPayload, target + ': rule payload');
        results.push({ ...item, chains: connection.chains, rule: connection.rule, rulePayload: connection.rulePayload });
        console.log('PASS ' + target + ' -> ' + item.expectedPolicy);
      } finally { request?.destroy(); response?.destroy(); }
    }
    console.log(`Loaded ${Object.keys(sources).length} MRS sets; ${results.length} real-rule routes passed (${mode}).`);
    completed = true;
  } finally {
    if (child && child.exitCode === null && child.pid) { const exited = once(child, 'exit'); child.kill(); await exited; }
    await fx.close();
    fixturesClosed = true;
    fs.writeFileSync(path.resolve('.test-runtime/rule-routing-' + mode + '-results.json'), JSON.stringify({ results, passed: completed }, null, 2));
    fs.writeFileSync(path.join(directory, 'core.log'), logs);
    fs.unlinkSync(path.join(directory, 'config.yaml'));
  }
  } finally {
    if (!fixturesClosed) await fx.close();
  }
}
async function main() {
  const args = process.argv.slice(2);
  if (args.length !== 2 || args[0] !== '--mihomo') throw new Error('Usage: --mihomo <official Mihomo executable>');
  const binary = path.resolve(args[1]);
  await runCase(binary, {}, 'default');
  await runCase(binary, {}, 'ip');
}
main().catch(error => { console.error(error.stack); process.exitCode = 1; });
