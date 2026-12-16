#!/usr/bin/env node
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const http = require('node:http');
const dgram = require('node:dgram');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const YAML = require('yaml');
const { fixtures, freePort } = require('./lib/network-fixtures');
const { cleanProxyEnvironment } = require('./lib/bettbox-core');

const projectRoot = path.resolve(__dirname, '..');
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));

function buildConfig(subscription, mode, options) {
  const source = fs.readFileSync(path.join(projectRoot, 'Script/mihomoScript.js'), 'utf8');
  const context = vm.createContext({ subscription, mode, options });
  vm.runInContext(source + '\npersonalSettings.dns.ecsMode = mode; Object.assign(ruleOptionsEnable, options); output = main(subscription);', context, { timeout: 4000 });
  return JSON.parse(JSON.stringify(context.output));
}

// Send a normal application DNS request to the core's UDP listener. The
// controller /dns/query resolves real addresses and cannot prove Fake-IP mode.
async function queryUdp(port, name) {
  const id = crypto.randomInt(65536);
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id); header.writeUInt16BE(0x0100, 2); header.writeUInt16BE(1, 4);
  const question = Buffer.concat(name.split('.').map(label => Buffer.concat([Buffer.from([label.length]), Buffer.from(label)])));
  const query = Buffer.concat([header, question, Buffer.from([0, 0, 1, 0, 1])]);
  const socket = dgram.createSocket('udp4');
  try {
    return await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('DNS UDP query timed out: ' + name)), 4000);
      socket.once('error', error => { clearTimeout(timer); reject(error); });
      socket.once('message', message => {
        clearTimeout(timer);
        try {
          assert.equal(message.readUInt16BE(0), id);
          const skipName = start => {
            let offset = start;
            while (message[offset]) {
              if ((message[offset] & 0xc0) === 0xc0) return offset + 2;
              offset += message[offset] + 1;
            }
            return offset + 1;
          };
          let offset = 12;
          for (let n = message.readUInt16BE(4); n; n--) offset = skipName(offset) + 4;
          const addresses = [];
          for (let n = message.readUInt16BE(6); n; n--) {
            offset = skipName(offset);
            const type = message.readUInt16BE(offset), length = message.readUInt16BE(offset + 8);
            offset += 10;
            if (type === 1 && length === 4) addresses.push([...message.subarray(offset, offset + 4)].join('.'));
            offset += length;
          }
          resolve({ rcode: message.readUInt16BE(2) & 15, addresses });
        } catch (error) { reject(error); }
      });
      socket.send(query, port, '127.0.0.1', error => { if (error) { clearTimeout(timer); reject(error); } });
    });
  } finally { socket.close(); }
}

function controller(port, secret) {
  return (route, method = 'GET', body) => new Promise((resolve, reject) => {
    const request = http.request({ hostname: '127.0.0.1', port, path: route, method, headers: { Authorization: 'Bearer ' + secret, 'Content-Type': 'application/json' }, agent: false }, response => {
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.on('end', () => {
        if (response.statusCode >= 400) return reject(new Error('Controller HTTP ' + response.statusCode + ': ' + Buffer.concat(chunks)));
        try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : null); } catch (error) { reject(error); }
      });
    });
    request.on('error', reject);
    request.setTimeout(5000, () => request.destroy(new Error('Controller timed out')));
    request.end(body === undefined ? undefined : JSON.stringify(body));
  });
}

async function runCase(binary, mode, parentDirectory, options = {}) {
  const followsServices = options.DNS跟随服务 !== false;
  const directory = path.join(parentDirectory, mode + (followsServices ? '' : '-general-dns'));
  fs.mkdirSync(directory, { recursive: true });
  const nodeDomain = 'private-node.example.test';
  const domestic = ['dns.alidns.com', 'doh.pub'];
  const foreign = ['cloudflare-dns.com', 'dns.google'];
  // Require a usable answer from each resolver even when the other one fails.
  const onlyResolver = new Map([['ordinary.personal-dns-fixture.com', foreign[0]], ['deb.debian.org', foreign[1]]]);
  const fx = await fixtures({
    dnsAddress: name => name === nodeDomain ? '127.0.0.1' : name === 'dns.msftncsi.com' ? '131.107.255.255' : '203.0.113.7',
    dnsStatus: ({ name, resolver }) => onlyResolver.has(name) && resolver !== onlyResolver.get(name) ? 503 : 200,
  });
  const subscription = fx.subscription();
  subscription.proxies[0].server = nodeDomain;
  subscription.dns = { 'proxy-server-nameserver': [`http://127.0.0.1:${fx.origin.port}/dns-query/private#ecs=192.0.2.0/24&ecs-override=true`] };
  const checks = [];
  const check = (name, callback) => { callback(); checks.push(name); };
  let child, logs = '';
  const configPath = path.join(directory, 'config.yaml');
  try {
    const config = buildConfig(subscription, mode, options);
    check('Public DoH uses only Cloudflare and Google without preferring H3', () => {
      assert.equal(config.dns['prefer-h3'], false);
      assert.deepEqual(config.dns.nameserver.map(address => new URL(address).hostname), foreign);
      assert.doesNotMatch(JSON.stringify(config.dns), /v\.recipes|dns\.quad9\.net/);
    });
    check('Personal direct domains bypass sniffing and FCM keeps real IPs', () => {
      assert(config.sniffer['skip-domain'].includes('rule-set:personal-direct'));
      assert(config.dns['fake-ip-filter'].includes('RULE-SET,googlefcm,real-ip'));
      assert(!config.dns['fake-ip-filter'].includes('RULE-SET,googlefcm,fake-ip'));
      if (followsServices) assert.deepEqual(config.dns['nameserver-policy']['rule-set:googlefcm'], config.dns['direct-nameserver']);
    });
    const dnsPort = await freePort(), controlPort = await freePort(), secret = crypto.randomUUID();
    const call = controller(controlPort, secret);
    // Use every checked-in MRS file in the real decoder. Inline personal sets
    // remain as generated, including exact vs suffix domain matching.
    for (const [name, provider] of Object.entries(config['rule-providers'])) {
      if (provider.type === 'inline') continue;
      const file = path.join(directory, name + '.mrs');
      fs.copyFileSync(path.join(projectRoot, 'Rules/generated', provider.behavior, name + '.mrs'), file);
      config['rule-providers'][name] = { type: 'file', behavior: provider.behavior, format: 'mrs', path: file };
    }
    assert(config['rule-providers']['personal-direct']);
    // Give a real DLsite host a conflicting general direct rule in the fixture.
    // Falling through to the general sets would return a real IP instead of a fake IP.
    const overlapId = 'fixture-general-direct';
    config['rule-providers'][overlapId] = { type: 'inline', behavior: 'domain', payload: ['www.dlsite.com'] };
    const generalFilter = config.dns['fake-ip-filter'].indexOf('RULE-SET,proxy@direct,real-ip');
    assert(generalFilter >= 0);
    config.dns['fake-ip-filter'].splice(generalFilter, 0, 'RULE-SET,' + overlapId + ',real-ip');
    // Intentional overlap tests that an ad block remains ahead of personal DNS.
    const adDomain = '0001-metrics1-drcn-dt-dbankcloud-cn.geac.dbankedge.cn';
    config['rule-providers']['personal-direct'].payload.push(adDomain);
    Object.assign(config, { 'mixed-port': await freePort(), 'allow-lan': false, 'bind-address': '127.0.0.1', 'external-controller': '127.0.0.1:' + controlPort, secret, tun: { enable: false }, ntp: { enable: false }, 'external-ui': '', 'external-ui-url': '', ipv6: false });
    for (const group of config['proxy-groups']) { group.interval = 0; group.lazy = true; }
    for (const provider of Object.values(config['proxy-providers'])) if (provider['health-check']) provider['health-check'].enable = false;

    // Change only resolver destinations to local DoH fixtures; selectors and
    // ECS URL parameters from the production script are kept for wire testing.
    const localResolver = address => {
      if (address.startsWith('rcode://')) return address;
      const split = address.indexOf('#');
      const endpoint = split < 0 ? address : address.slice(0, split);
      const fragment = split < 0 ? '' : address.slice(split);
      if (endpoint.endsWith('/dns-query/private')) return address;
      const name = new URL(endpoint).hostname;
      return `http://127.0.0.1:${fx.origin.port}/dns-query/${encodeURIComponent(name)}` + fragment;
    };
    const mapResolvers = values => Array.isArray(values) ? values.map(localResolver) : localResolver(values);
    for (const key of ['nameserver', 'direct-nameserver', 'proxy-server-nameserver']) config.dns[key] = mapResolvers(config.dns[key]);
    for (const key of ['nameserver-policy', 'proxy-server-nameserver-policy']) {
      if (config.dns[key]) config.dns[key] = Object.fromEntries(Object.entries(config.dns[key]).map(([name, values]) => [name, mapResolvers(values)]));
    }
    Object.assign(config.dns, { listen: '127.0.0.1:' + dnsPort, ipv6: false, 'default-nameserver': ['127.0.0.1:' + fx.udpPort], 'use-system-hosts': false });
    fs.writeFileSync(configPath, YAML.stringify(config));
    child = spawn(binary, ['-d', directory, '-f', configPath], { windowsHide: true, env: cleanProxyEnvironment(), stdio: ['ignore', 'pipe', 'pipe'] });
    let launchError;
    child.on('error', error => { launchError = error; });
    for (const stream of [child.stdout, child.stderr]) stream.on('data', chunk => { logs = (logs + chunk).slice(-100000); });
    let ready = false;
    for (let attempt = 0; attempt < 70; attempt++) {
      if (launchError) throw launchError;
      if (child.exitCode !== null) throw new Error('Mihomo exited: ' + logs.slice(-3000));
      try { await call('/version'); ready = true; break; } catch { await delay(100); }
    }
    assert(ready, 'Isolated controller must become ready');
    const expectedProviders = Object.keys(config['rule-providers']);
    let providers;
    for (let attempt = 0; attempt < 60; attempt++) {
      providers = (await call('/providers/rules')).providers;
      if (expectedProviders.every(name => providers[name]?.ruleCount > 0)) break;
      await delay(100);
    }
    check('All generated and inline rule sets decode', () => assert(expectedProviders.every(name => providers[name]?.ruleCount > 0)));
    for (const [group, name] of Object.entries({ '代理连接': 'HK 01', '代理DNS': '代理连接', 'AI': 'US 01' })) await call('/proxies/' + encodeURIComponent(group), 'PUT', { name });
    const dlsiteGroup = await call('/proxies/' + encodeURIComponent('DLsite'));
    check('DLsite retains the Japan default group', () => assert.equal(dlsiteGroup.now, '日本'));
    const ehentaiGroup = await call('/proxies/' + encodeURIComponent('EHentai'));
    check('EHentai retains the US default group', () => assert.equal(ehentaiGroup.now, '美国'));
    for (const [group, name] of Object.entries({ PikPak: '美国', GOOGLE: '日本', Media: '美国' })) await call('/proxies/' + encodeURIComponent(group), 'PUT', { name });

    const directHosts = ['download.nvidia.com', 'cn.download.nvidia.com', 'international.download.nvidia.com',
      'st.dl.pinyuncloud.com', 'steampipe-kr.akamaized.net', 'steampipe-partner.akamaized.net',
      'time.windows.com', 'time.apple.com', 'msftconnecttest.com', 'ipv6.msftconnecttest.com'];
    const proxyHosts = ['child.download.nvidia.com', 'assets1.xboxlive.com', 'xvcf1.xboxlive.com', 'huggingface.co',
      'ollama.com', 'challenges.cloudflare.com', 'newassets.hcaptcha.com', 'cn.bing.com', 'cn.bing.net',
      'cn.mm.bing.net', 'r.bing.com', 'th.bing.com', 'bj1.api.bing.com'];
    const fakeCases = [
      ...directHosts.map(name => [name, false, 'Personal direct host gets a real IP: ' + name]),
      ...proxyHosts.map(name => [name, true, 'General proxy host gets a fake IP: ' + name]),
      ['learn.microsoft.com', false, 'Personal exact direct rule receives a real IP'],
      ['child.learn.microsoft.com', true, 'Child domain stays outside exact direct rule'],
      ['www.nature.com', false, 'Personal suffix direct rule receives a real IP'],
      ['cdn.steamcontent.com', false, 'Steam content CDN resolves directly for local download routing'],
      ['dns.msftncsi.com', false, 'Windows connectivity check receives its expected public IPv4 answer'],
      ['baidu.com', false, 'Upstream domestic real-IP rule'],
      ['www.apple.com', false, 'Upstream proxy@direct exception gets a real IP'],
      ['store.steampowered.com', true, 'General proxy domain stays on Fake-IP'],
      ['chatgpt.com', true, 'AI retains Fake-IP'],
      ['copilot.microsoft.com', true, 'AI stays ahead of Microsoft'],
      ['www.dlsite.com', true, 'DLsite retains Fake-IP ahead of conflicting general direct rule'],
      ['mypikpak.com', true, 'PikPak retains Fake-IP'],
      ['o4504926511693824.ingest.sentry.io', true, 'PikPak overrides Sentry direct exception'],
      ['mtalk.google.com', false, 'FCM retains real-IP for push connections'],
      ['youtube.com', true, 'YouTube retains Fake-IP in Media'],
      ['netflix.com', true, 'Netflix retains Fake-IP in Media'],
      ['exhentai.org', true, 'EHentai retains Fake-IP'],
      ['drive.usercontent.google.com', true, 'Google stays on Fake-IP'],
      [adDomain, true, 'Ads stay before the deliberately overlapping direct entry'],
    ];
    for (const [name, expectedFake, label] of fakeCases) {
      const answer = await queryUdp(dnsPort, name);
      check(label, () => {
        assert.equal(answer.rcode, 0, name);
        assert(answer.addresses.length, name + ' must have A answer');
        const actualFake = answer.addresses.every(address => /^198\.(18|19)\./.test(address));
        assert.equal(actualFake, expectedFake, name + ': ' + answer.addresses.join(','));
        if (!expectedFake) assert.deepEqual(answer.addresses, [name === 'dns.msftncsi.com' ? '131.107.255.255' : '203.0.113.7']);
      });
    }

    // The controller is used only for the independent real-resolver path test.
    // Fake-IP assertions above all came from the UDP DNS listener.
    async function realQuery(name, expectedRoute, expectedResolver) {
      await call('/cache/dns/flush', 'POST');
      const start = fx.seen.length;
      const response = await call('/dns/query?name=' + encodeURIComponent(name) + '&type=A').catch(error => { error.message = name + ': ' + error.message; throw error; });
      await delay(30);
      const records = fx.seen.slice(start).filter(record => record.kind === 'dns' && record.name === name);
      assert(records.length, name + ' must reach a fixture resolver');
      assert(records.every(record => record.route === expectedRoute), name + ' route: ' + JSON.stringify(records));
      assert(records.every(record => expectedResolver.includes(record.resolver)), name + ' resolver: ' + JSON.stringify(records));
      assert(response.Answer?.some(answer => answer.type === 1 && answer.data === '203.0.113.7'), name + ' must return fixture A record');
      checks.push('Real DNS path: ' + name + ' -> ' + expectedRoute);
      return records;
    }
    for (const [name, resolver] of onlyResolver) {
      const records = await realQuery(name, 'HK 01', foreign);
      check('General DNS gets an answer from ' + resolver, () => assert(records.some(record => record.resolver === resolver)));
    }
    for (const name of directHosts) await realQuery(name, 'DIRECT', domestic);
    for (const name of proxyHosts) await realQuery(name, 'HK 01', foreign);
    await call('/proxies/' + encodeURIComponent('代理DNS'), 'PUT', { name: '日本' });
    fx.origin.closeConnections();
    await delay(30);
    await realQuery('114bank.co.jp', 'JP 01', foreign);
    await call('/proxies/' + encodeURIComponent('代理DNS'), 'PUT', { name: '代理连接' });
    fx.origin.closeConnections();
    await delay(30);
    await realQuery('mtalk.google.com', 'DIRECT', domestic);
    await call('/proxies/' + encodeURIComponent('FCM'), 'PUT', { name: '代理连接' });
    fx.origin.closeConnections();
    await delay(30);
    await realQuery('mtalk.google.com', 'DIRECT', domestic);
    await realQuery('alt1-mtalk.google.com', 'DIRECT', domestic);
    if (!followsServices) {
      await call('/proxies/' + encodeURIComponent('代理连接'), 'PUT', { name: 'US 01' });
      fx.origin.closeConnections();
      await delay(30);
      await realQuery('my.kaspersky.com', 'DIRECT', domestic);
      await realQuery('chatgpt.com', 'US 01', foreign);
      await realQuery('www.dlsite.com', 'US 01', foreign);
      await realQuery('www.youtube.com', 'US 01', foreign);
    } else {
      for (const domain of ['learn.microsoft.com', 'www.nature.com', 'cdn.steamcontent.com', 'www.apple.com']) await realQuery(domain, 'DIRECT', domestic);
      for (const domain of ['child.learn.microsoft.com', 'store.steampowered.com', 'apple.com']) await realQuery(domain, 'HK 01', foreign);
      for (const domain of ['chatgpt.com', 'copilot.microsoft.com']) await realQuery(domain, 'US 01', foreign);
      await realQuery('www.dlsite.com', 'JP 01', foreign);
      for (const domain of ['www.youtube.com', 'youtubei.googleapis.com', 'netflix.com']) await realQuery(domain, 'US 01', foreign);
      for (const domain of ['mypikpak.com', 'o4504926511693824.ingest.sentry.io']) await realQuery(domain, 'US 01', foreign);
      await realQuery('exhentai.org', 'US 01', foreign);
      for (const domain of ['drive.google.com', 'drive.usercontent.google.com', 'drive-data-export.usercontent.google.com']) await realQuery(domain, 'JP 01', foreign);
      await call('/proxies/' + encodeURIComponent('EHentai'), 'PUT', { name: '日本' });
      await call('/proxies/' + encodeURIComponent('Media'), 'PUT', { name: '代理连接' });
      fx.origin.closeConnections();
      await delay(30);
      await realQuery('exhentai.org', 'JP 01', foreign);
      for (const domain of ['www.youtube.com', 'netflix.com']) await realQuery(domain, 'HK 01', foreign);
    }

    const beforeAd = fx.seen.length;
    const adAnswer = await call('/dns/query?name=' + encodeURIComponent(adDomain) + '&type=A');
    check('Ads still produce NXDOMAIN without contacting direct DNS', () => {
      assert.equal(adAnswer.Status, 3);
      assert(!fx.seen.slice(beforeAd).some(record => record.kind === 'dns' && record.name === adDomain));
    });
    const publicRecords = fx.seen.filter(record => record.kind === 'dns' && [...domestic, ...foreign].includes(record.resolver));
    check('All selected public resolvers receive actual DNS wire queries', () => {
      for (const resolver of [...domestic, ...foreign]) assert(publicRecords.some(record => record.resolver === resolver), resolver);
    });
    if (mode === 'resolver-default') {
      check('Default public DNS sends no forced ECS on the wire', () => assert(publicRecords.length && publicRecords.every(record => record.ecs.length === 0)));
    } else {
      check('Upstream ECS on wire: dns.google', () => {
        const records = publicRecords.filter(record => record.resolver === 'dns.google');
        assert(records.length && records.every(record => record.ecs.some(ecs => ecs.family === 1 && ecs.prefix === 24 && ecs.address === '8.8.8.0')), JSON.stringify(records));
      });
      check('Cloudflare does not inherit unrelated public ECS', () => {
        const records = publicRecords.filter(record => record.resolver === 'cloudflare-dns.com');
        assert(records.length && records.every(record => record.ecs.length === 0));
      });
    }
    const privateRecords = fx.seen.filter(record => record.kind === 'dns' && record.name === nodeDomain && record.resolver === 'private');
    check('Private node DNS stays direct and preserves its own ECS on the wire', () => {
      assert(privateRecords.length, 'Private node must actually resolve before proxy connect');
      assert(privateRecords.every(record => record.route === 'DIRECT' && record.ecs.some(ecs => ecs.family === 1 && ecs.prefix === 24 && ecs.address === '192.0.2.0')));
      assert(!fx.seen.some(record => record.kind === 'dns' && record.name === nodeDomain && [...domestic, ...foreign].includes(record.resolver)), 'Public resolvers must not receive private node DNS');
    });
    return { mode, options, passed: true, checks };
  } catch (error) {
    error.message += '\nDNS core log: ' + logs.slice(-3500);
    throw error;
  } finally {
    if (child && child.exitCode === null) { child.kill(); await Promise.race([once(child, 'exit'), delay(3000)]); }
    await fx.close();
    fs.writeFileSync(path.join(directory, 'core.log'), logs);
    if (fs.existsSync(configPath)) fs.unlinkSync(configPath);
  }
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length !== 2 || args[0] !== '--mihomo') throw new Error('Usage: --mihomo <official Mihomo executable>');
  const binary = path.resolve(args[1]);
  const directory = path.join(projectRoot, '.test-runtime', 'dns-behavior-' + crypto.randomUUID());
  fs.mkdirSync(directory, { recursive: true });
  const results = [];
  try {
    for (const mode of ['resolver-default', 'upstream']) results.push(await runCase(binary, mode, directory));
    results.push(await runCase(binary, 'resolver-default', directory, { DNS跟随服务: false }));
    const passed = results.every(result => result.passed);
    const checks = results.reduce((sum, result) => sum + result.checks.length, 0);
    console.log(JSON.stringify({ passed, checks, results }, null, 2));
  } finally {
    fs.writeFileSync(path.join(directory, 'results.json'), JSON.stringify({ passed: results.length === 3 && results.every(result => result.passed), results }, null, 2));
  }
}
main().catch(error => { console.error(error.stack || error.message); process.exitCode = 1; });
