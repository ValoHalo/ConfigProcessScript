#!/usr/bin/env node
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const espree = require('espree');
const { getQuickJS } = require('quickjs-emscripten');
const { generate, build, personalList, validateProviderReferences } = require('../Tools/build-scripts');
const root = path.resolve(__dirname, '..');
const code = fs.readFileSync(path.join(root, 'Script/mihomoScript.js'), 'utf8');
const fixture = () => ({ proxies: ['HK 01', 'US 01', 'JP 01', 'US 02'].map((name, i) => ({ name, type: 'ss', server: 'node' + i + '.example.net', port: 443, cipher: 'aes-128-gcm', password: 'fixture' })) });
const clone = value => JSON.parse(JSON.stringify(value));
function evaluate(source, input, options = {}, entry = 'main') {
  const ctx = vm.createContext({ input: clone(input) });
  vm.runInContext(source + '\nObject.assign(ruleOptionsEnable,' + JSON.stringify(options) + ');\nresult = ' + entry + '(input);', ctx, { timeout: 4000 });
  return clone(ctx.result);
}
let count = 0;
function test(name, check) { check(); count++; console.log('PASS ' + name); }

async function main() {
  const input = fixture(), base = evaluate(code, input, {}, 'buildBaseConfig'), current = evaluate(code, input);
  test('Generated full script is current and standalone ES2020', () => { assert.equal(generate(), code); build({ check: true }); espree.parse(code, { ecmaVersion: 2020, sourceType: 'script' }); });
  test('Bettbox options are editable static booleans with descriptions', () => {
    const ast = espree.parse(code, { ecmaVersion: 2020, sourceType: 'script', range: true });
    const declarations = ast.body.filter(node => node.type === 'VariableDeclaration').flatMap(node => node.declarations);
    const marker = declarations.find(node => node.id.name === 'Compatible_With_Bettbox');
    assert(code.slice(0, 2000).includes('Compatible_With_Bettbox'), 'Bettbox only scans the first 2000 characters');
    assert.equal(marker.init.properties[0].key.name, 'ruleOptionsEnable');
    assert.equal(marker.init.properties[0].value.value, true);
    const options = declarations.find(node => node.id.name === 'ruleOptionsEnable');
    assert.equal(options.init.type, 'ObjectExpression');
    assert(options.range[0] < declarations.find(node => node.id.name === 'ruleProviderDefinitions').range[0]);
    for (const entry of options.init.properties) {
      assert.equal(entry.type, 'Property');
      assert.equal(entry.computed, false);
      assert.equal(entry.value.type, 'Literal');
      assert.equal(typeof entry.value.value, 'boolean');
      assert(code.slice(entry.range[1]).split('\n')[0].includes('//'), entry.key.name + ': missing switch description');
    }
    const context = vm.createContext({});
    vm.runInContext(code + '\nmetadata = { options: ruleOptionsEnable, icons: Object.fromEntries(serviceConfigs.map(service => [service.name, service.icon])) };', context);
    for (const key of Object.keys(context.metadata.options)) assert.match(context.metadata.icons[key], /^https:\/\//, key + ': missing Bettbox switch icon');
    // The generated booleans also remain editable as ordinary script settings.
    const edited = code.replace(/(EHentai:\s*)true(,\s*\/\/)/, '$1false$2');
    assert.notEqual(edited, code);
    const result = evaluate(edited, input);
    assert(!result['proxy-groups'].some(group => group.name === 'EHentai'));
    assert.equal(result['rule-providers'].ehentai, undefined);
    assert(!Object.keys(result.dns['nameserver-policy']).some(key => key.includes('ehentai')));
    // Bettbox stores custom-options separately and assigns them before main.
    assert.deepEqual(evaluate(code, input, { EHentai: false }), result);
  });
  test('Personal additions preserve generic group behavior and connection settings', () => {
    const behavior = group => Object.fromEntries(Object.entries(group).filter(([key]) => !['icon', 'hidden'].includes(key)));
    const direct = cfg => behavior(cfg['proxy-groups'].find(g => g.name === '直接连接'));
    assert.deepEqual(direct(current), direct(base));
    for (const key of ['proxies', 'profile', 'experimental', 'ipv6', 'tcp-concurrent', 'unified-delay', 'keep-alive-interval']) assert.deepEqual(current[key], base[key]);
    assert.equal(current['sub-rules'], undefined);
    assert.deepEqual(current['proxy-providers'], base['proxy-providers']);
  });
  test('Application routing preserves personal priorities and aggregate fallbacks', () => {
    const replaced = new Set(['DST-PORT,5228-5230,直接连接']);
    assert.deepEqual(current.rules.filter(rule => base.rules.includes(rule)), base.rules.filter(rule => !replaced.has(rule)));
    assert(current.rules.indexOf('DOMAIN,login.microsoftonline.com,直接连接') < current.rules.indexOf('RULE-SET,proxy@direct,直接连接'));
    const fcm = current.rules.indexOf('RULE-SET,googlefcm,FCM');
    assert(current.rules.indexOf('DOMAIN,login.microsoftonline.com,直接连接') < fcm);
    assert(fcm < current.rules.indexOf('RULE-SET,proxy@direct,直接连接'));
    const portFallback = current.rules.indexOf('DST-PORT,5228-5230,FCM');
    assert(portFallback > current.rules.indexOf('RULE-SET,direct-lite,直接连接'));
    assert(portFallback < current.rules.indexOf('RULE-SET,telegram_ip,TELEGRAM,no-resolve'));
    const guard = current.rules.indexOf('AND,((NETWORK,UDP),(RULE-SET,ai)),REJECT');
    for (const [id, group] of [['googlefcm', 'FCM'], ['youtube', 'Media'], ['telegram', 'TELEGRAM'], ['discord', 'Discord'], ['twitter', 'Twitter'], ['pikpak', 'PikPak'], ['pikpak-extra', 'PikPak'], ['ehentai', 'EHentai']]) {
      const index = current.rules.indexOf('RULE-SET,' + id + ',' + group);
      assert(index > guard, id + ': service routing must follow the AI UDP guard');
      assert(index < current.rules.indexOf('RULE-SET,google,GOOGLE'), id + ': service routing must precede Google parent domains');
      assert(index < current.rules.indexOf('RULE-SET,proxy@direct,直接连接'), id + ': service routing must precede general direct exceptions');
    }
    assert(current.rules.includes('RULE-SET,twitter_ip,Twitter'));
    assert.equal(current['rule-providers'].twitter_ip.behavior, 'ipcidr');
    assert(!current['proxy-groups'].some(group => /Google Drive/i.test(group.name)));
  });
  test('Steam CM and download CDN stay direct while store and community fall back to proxy', () => {
    assert(!current['proxy-groups'].some(group => group.name === 'Steam'));
    assert.equal(current['rule-providers'].steam, undefined);
    for (const rule of ['DOMAIN-SUFFIX,steamcontent.com,直接连接', 'DOMAIN-SUFFIX,steamserver.net,直接连接', 'DOMAIN,api.steampowered.com,直接连接', 'DOMAIN,clientconfig.akamai.steamstatic.com,直接连接']) {
      assert(current.rules.includes(rule), rule + ': missing Steam direct rule');
    }
    assert(current.rules.indexOf('RULE-SET,proxy@direct,直接连接') < current.rules.indexOf('RULE-SET,google,GOOGLE'));
  });
  test('Retired groups are absent while YouTube and Netflix stay under Media', () => {
    for (const name of ['Steam', 'Apple', 'Meta', 'Line', '下载相关', '风控安全', '代理QUIC', 'Netflix', 'YouTube', 'Microsoft', 'OneDrive']) {
      assert(!current['proxy-groups'].some(group => group.name === name), name + ': retired group must not exist');
    }
    for (const id of ['steam', 'apple', 'meta', 'line', 'download', 'safe', 'safe_ip', 'facebook_ip', 'microsoft', 'netflix']) {
      assert.equal(current['rule-providers'][id], undefined, id + ': retired provider must not be registered');
    }
    assert(current.rules.includes('RULE-SET,youtube,Media'));
    assert(current.rules.includes('RULE-SET,media,Media'));
    assert(current.rules.includes('RULE-SET,media_ip,Media'));
  });
  test('Microsoft rules remain exact and academic rules remain suffixes', () => {
    assert(current.rules.includes('DOMAIN,login.microsoftonline.com,直接连接'));
    assert(!current.rules.includes('DOMAIN-SUFFIX,login.microsoftonline.com,直接连接'));
    assert(current.rules.includes('DOMAIN-SUFFIX,arxiv.org,直接连接'));
  });
  test('AI starts in the preferred region and allows individual nodes', () => {
    const group = current['proxy-groups'].find(g => g.name === 'AI');
    assert.deepEqual(group.proxies, ['美国', '日本']);
    assert.deepEqual(group.use, ['节点']);
    const allowed = new RegExp(group.filter);
    assert(allowed.test('US 01') && allowed.test('JP 01') && !allowed.test('HK 01') && !allowed.test('xUS 01'));
    assert.equal(group['include-all-providers'], undefined);
    assert.equal(current.rules[current.rules.indexOf('RULE-SET,ai,AI') + 1], 'AND,((NETWORK,UDP),(RULE-SET,ai)),REJECT');
  });
  test('DLsite is a normal selector defaulting to Japan', () => {
    const group = current['proxy-groups'].find(g => g.name === 'DLsite');
    assert.equal(group.type, 'select'); assert.equal(group.proxies[0], '日本');
    assert.equal(group['include-all-providers'], true); assert(group.proxies.includes('代理连接'));
    assert(!group.proxies.includes('REJECT'));
  });
  test('Verified downloads stay direct with a stale disabled download switch', () => {
    const legacy = evaluate(code, input, { 大流量下载直连: false });
    assert.deepEqual(legacy, current);
    assert(!current['proxy-groups'].some(g => g.name === '下载更新'));
    assert(current.rules.includes('DOMAIN,download.windowsupdate.com,直接连接'));
    assert(!current.rules.includes('DOMAIN-SUFFIX,windowsupdate.com,直接连接'));
  });
  test('Retired Microsoft and OneDrive groups leave only direct exceptions', () => {
    for (const name of ['Microsoft', 'OneDrive']) {
      assert(!current['proxy-groups'].some(g => g.name === name || g.proxies?.includes(name)));
      assert.deepEqual(evaluate(code, input, { [name]: true }), current);
    }
    assert.equal(current['rule-providers'].microsoft, undefined);
    assert.equal(current.dns['nameserver-policy']['rule-set:microsoft'], undefined);
    assert(!current.rules.some(rule => /PROCESS-NAME,OneDrive|sub-app-microsoft|sub-onedrive/i.test(rule)));
    assert(!current.rules.some(rule => /^DOMAIN(?:-SUFFIX)?,(?:login[.a-z]+|onedrive[.a-z]+),代理连接$/.test(rule)));
    assert.equal(current.rules.at(-1), 'MATCH,代理连接');
  });
  test('Disabling optional services removes their rules, groups and DNS policies', () => {
    const off = evaluate(code, input, { DLsite: false, AI固定出口: false });
    assert(!off['proxy-groups'].some(g => g.name === 'DLsite'));
    assert.equal(off['rule-providers'].dlsite, undefined);
    assert(!Object.keys(off.dns['nameserver-policy']).some(k => k.includes('dlsite')));
    const normal = off['proxy-groups'].find(g => g.name === 'AI');
    assert.equal(normal['include-all-providers'], true);
    assert(normal.proxies.includes('日本') && normal.proxies.includes('美国'));
    assert(!normal.proxies.includes('REJECT'));
  });
  test('DNS includes personal resolver choices without forcing an unrelated ECS subnet', () => {
    for (const key of ['default-nameserver', 'direct-nameserver', 'prefer-h3', 'enhanced-mode', 'fake-ip-filter-mode']) assert.deepEqual(current.dns[key], base.dns[key]);
    assert.deepEqual(current.dns.nameserver, ['https://cloudflare-dns.com/dns-query#代理DNS', 'https://dns.google/dns-query#代理DNS']);
    assert.equal(current.dns['prefer-h3'], false);
    assert.equal(current.hosts['cn.bing.com'], undefined);
    assert.equal(current.hosts['dns.quad9.net'], undefined);
    assert.deepEqual(current.hosts['cloudflare-dns.com'], ['1.1.1.1', '1.0.0.1', '2606:4700:4700::1111', '2606:4700:4700::1001']);
    assert(current.dns['nameserver-policy']['rule-set:ai'].every(s => s.includes('#AI')));
    assert(current.dns['nameserver-policy']['rule-set:dlsite'].every(s => s.includes('#DLsite')));
    assert(!Object.keys(current.dns['nameserver-policy']).some(k => k.includes('ai,') || k.includes(',ai')));
    assert(!current.dns['nameserver-policy']['rule-set:ai'].some(s => s.includes('ecs=')));
    assert(!current.dns['nameserver-policy']['rule-set:dlsite'].some(s => s.includes('ecs=')));
    const policyKeys = Object.keys(current.dns['nameserver-policy']);
    assert(policyKeys.indexOf('rule-set:personal-direct') < policyKeys.indexOf('rule-set:dlsite'));
    assert(policyKeys.indexOf('rule-set:dlsite') < policyKeys.findIndex(k => k.includes('proxy-lite')));
  });
  test('An empty general list leaves proxy resolvers alone and optional additions stay outside service DNS', () => {
    for (const output of [current, evaluate(code, input, { DNS跟随服务: false })]) {
      assert.deepEqual(output.dns.nameserver, base.dns.nameserver);
      assert.doesNotMatch(JSON.stringify(output.dns), /v\.recipes|quad9\.net/);
      for (const [key, addresses] of Object.entries(output.dns['nameserver-policy'])) {
        if (addresses.some(address => address.includes('#代理DNS'))) assert.deepEqual(addresses, base.dns.nameserver, key);
      }
    }
    const general = 'https://extra.example.net/dns-query#代理DNS';
    const extra = evaluate(code + '\npersonalSettings.dns.general = [' + JSON.stringify(general) + '];', input);
    assert.deepEqual(extra.dns.nameserver, [...base.dns.nameserver, general]);
    assert.deepEqual(extra.dns['nameserver-policy']['rule-set:proxy-lite'], extra.dns.nameserver);
    for (const id of ['ai', 'dlsite', 'youtube', 'ehentai']) {
      assert(!extra.dns['nameserver-policy']['rule-set:' + id].includes(general), id);
    }
  });
  test('Sniffer skips personal-direct exactly when the inline provider exists', () => {
    assert.deepEqual(current.sniffer, { ...base.sniffer, 'skip-domain': [...base.sniffer['skip-domain'], 'rule-set:personal-direct'] });
    const off = evaluate(code + '\npersonalSettings.dns.directRules = false;', input);
    assert.equal(off['rule-providers']['personal-direct'], undefined);
    assert.deepEqual(off.sniffer, base.sniffer);
    validateProviderReferences(off);
  });
  test('Verified download hosts use exact personal direct DNS rules', () => {
    const direct = current['rule-providers']['personal-direct'].payload;
    assert(direct.includes('login.microsoftonline.com'));
    assert(!direct.includes('+.login.microsoftonline.com'));
    assert(direct.includes('+.arxiv.org'));
    assert(direct.includes('+.steamcontent.com'));
    assert(direct.includes('+.steamserver.net'));
    const filters = current.dns['fake-ip-filter'];
    assert(filters.indexOf('RULE-SET,ads,fake-ip') < filters.indexOf('RULE-SET,personal-direct,real-ip'));
    assert(direct.includes('officecdn.microsoft.com') && !direct.includes('+.officecdn.microsoft.com'));
    assert(!direct.includes('globalcdn.nuget.org'));
    for (const domain of ['download.nvidia.com', 'cn.download.nvidia.com', 'international.download.nvidia.com',
      'st.dl.pinyuncloud.com', 'steampipe-kr.akamaized.net', 'steampipe-partner.akamaized.net',
      'time.windows.com', 'time.apple.com', 'msftconnecttest.com', 'ipv6.msftconnecttest.com']) {
      assert(current.rules.includes('DOMAIN,' + domain + ',直接连接'), domain);
      assert(direct.includes(domain) && !direct.includes('+.' + domain), domain);
    }
    for (const domain of ['assets1.xboxlive.com', 'xvcf1.xboxlive.com']) assert(!direct.includes(domain));
    assert.deepEqual(current.dns['nameserver-policy']['rule-set:personal-direct'], current.dns['direct-nameserver']);
    assert.equal(current['rule-providers']['personal-download'], undefined);
  });
  test('Subscription node ECS stays intact and the upstream ECS mode is opt-in', () => {
    const custom = fixture();
    custom.dns = { 'proxy-server-nameserver': ['https://private.example.net/dns-query#DIRECT&ecs=192.0.2.0/24&ecs-override=true'] };
    assert(evaluate(code, custom).dns['proxy-server-nameserver'][0].includes('ecs=192.0.2.0/24&ecs-override=true'));
    const legacy = evaluate(code.replace('"ecsMode": "resolver-default"', '"ecsMode": "upstream"'), input);
    assert.deepEqual(legacy.dns.nameserver.map(address => address.replace(/&ecs=[^&]+/g, '').replace(/&ecs-override=[^&]+/g, '')), current.dns.nameserver);
    assert(legacy.dns.nameserver.find(address => address.includes('dns.google')).includes('&ecs=8.8.8.8/24'));
    assert(!legacy.dns.nameserver.find(address => address.includes('cloudflare-dns.com')).includes('ecs='));
  });
  test('Published script replaces domestic-only node DNS and leaves missing node DNS absent', () => {
    assert(!Object.hasOwn(current.dns, 'proxy-server-nameserver'));
    const custom = fixture();
    custom.dns = { 'proxy-server-nameserver': ['223.5.5.5', 'https://doh.pub/dns-query'] };
    const output = evaluate(code, custom);
    assert.deepEqual(output.dns['proxy-server-nameserver'], [
      'https://dns.alidns.com/dns-query#直接连接',
      'https://doh.pub/dns-query#直接连接&h3=false',
    ]);
    assert.deepEqual(output.dns['direct-nameserver'], current.dns['direct-nameserver']);
    assert.equal(output.dns['prefer-h3'], false);
  });
  test('Client controls listener, controller and TUN settings', () => {
    for (const key of ['tun', 'allow-lan', 'mixed-port', 'external-controller', 'secret']) assert.equal(current[key], undefined);
    assert.deepEqual(input, fixture());
  });
  test('Personal lists cannot silently widen exact matches or inject targets', () => {
    assert.deepEqual(personalList('DOMAIN,example.com', 'test', ['DOMAIN']), ['DOMAIN,example.com']);
    assert.throws(() => personalList('DOMAIN-SUFFIX,example.com', 'test', ['DOMAIN']));
    assert.throws(() => personalList('DOMAIN,example.com,DIRECT', 'test', ['DOMAIN']));
  });
  const dir = fs.mkdtempSync(path.join(root, '.test-runtime/build-'));
  for (const file of ['src', 'config', 'Rules/personal']) fs.cpSync(path.join(root, file), path.join(dir, file), { recursive: true });
  test('Build rejects invalid thresholds and applies custom rates and latency tolerance', () => {
    const file = path.join(dir, 'Rules/personal/settings.json');
    const original = fs.readFileSync(file, 'utf8');
    const settings = JSON.parse(original);
    assert.deepEqual(settings.nodeGroups, { maxAutoRate: 1, lowRateMax: 0.5, urlTestTolerance: 60 });
    assert.deepEqual(settings.dns.general, []);
    const save = nodeGroups => fs.writeFileSync(file, JSON.stringify({ ...settings, nodeGroups }));
    try {
      save(undefined);
      assert.throws(() => generate(dir), /nodeGroups.maxAutoRate/);
      for (const [key, invalid] of Object.entries({
        maxAutoRate: [0, -1, null, '1'], lowRateMax: [-1, 1.1, null, '0.5'], urlTestTolerance: [-1, 1.1, 65536, null, '60'],
      })) {
        for (const value of invalid) {
          save({ ...settings.nodeGroups, [key]: value });
          assert.throws(() => generate(dir), new RegExp('nodeGroups[.]' + key));
        }
      }
      save({ maxAutoRate: 0.75, lowRateMax: 0.25, urlTestTolerance: 42 });
      const custom = fixture();
      const names = ['HK 0.25x', 'HK 0.5x', 'HK 0.75x', 'HK 1x'];
      custom.proxies.forEach((proxy, i) => { proxy.name = names[i]; });
      const groups = evaluate(generate(dir), custom)['proxy-groups'];
      for (const group of groups.filter(group => group.type === 'url-test')) assert.equal(group.tolerance, 42);
      const matched = label => names.filter(name => new RegExp(groups.find(group => group.name === label).filter).test(name));
      for (const label of ['最低延迟', '故障转移', '香港|最低延迟']) assert.deepEqual(matched(label), names.slice(0, 3));
      assert.deepEqual(matched('低倍率节点'), [names[0]]);
      assert.deepEqual(matched('高倍率节点'), [names[3]]);
    } finally { fs.writeFileSync(file, original); }
  });
  test('Publication derives every active provider from this repository manifest', () => {
    fs.writeFileSync(path.join(dir, 'config/project.json'), JSON.stringify({ repository: 'example/config', branch: 'main' }));
    const published = evaluate(generate(dir), input);
    const manifest = JSON.parse(fs.readFileSync(path.join(dir, 'config/rule-sources.json'), 'utf8'));
    const retired = new Set(['steam', 'apple', 'meta', 'line', 'facebook_ip']);
    const httpProviders = Object.entries(published['rule-providers']).filter(([, provider]) => provider.type === 'http');
    assert.deepEqual(httpProviders.map(([id]) => id).sort(), Object.keys(manifest.rulesets).filter(id => !manifest.rulesets[id].publishOnly && !retired.has(id)).sort());
    for (const [id, provider] of httpProviders) {
      assert.equal(provider.url, 'https://raw.githubusercontent.com/example/config/main/Rules/generated/' + manifest.rulesets[id].behavior + '/' + id + '.mrs');
      assert.equal(provider.path, './rules/personal-' + id + '.mrs');
      assert.equal(provider.format, 'mrs');
      assert.equal(provider.interval, 86400);
      assert.equal(provider.proxy, '代理连接');
    }
  });
  test('Base providers and service providers are independent for each execution', () => {
    const ctx = vm.createContext({ input: fixture() });
    vm.runInContext(code + '\nfirst = main(input); first["rule-providers"].ads.url = "modified"; first["rule-providers"].dlsite.path = "modified"; second = main(input); base = buildBaseConfig(input);', ctx, { timeout: 4000 });
    assert.deepEqual(clone(ctx.second), current);
    assert.equal(ctx.base['rule-providers'].dlsite, undefined);
  });
  test('Missing routing and DNS providers prevent generating a release', () => {
    const file = path.join(dir, 'config/rule-sources.json');
    const originalManifest = fs.readFileSync(file, 'utf8');
    try {
      for (const id of ['telegram_ip', 'dnsmasq-china-lite', 'dlsite', 'twitter_ip']) {
        const manifest = JSON.parse(originalManifest);
        delete manifest.rulesets[id];
        fs.writeFileSync(file, JSON.stringify(manifest));
        assert.throws(() => generate(dir), new RegExp('Missing rule provider definition: ' + id));
      }
      const manifest = JSON.parse(originalManifest);
      manifest.rulesets.ads.behavior = 'unknown';
      fs.writeFileSync(file, JSON.stringify(manifest));
      assert.throws(() => generate(dir), /Invalid published rule provider: ads/);
    } finally { fs.writeFileSync(file, originalManifest); }
  });
  test('References in sub-rules, DNS filters, policies and sniffer lists are checked', () => {
    for (const field of [
      { rules: ['AND,((NETWORK,UDP),(RULE-SET,missing)),REJECT'] },
      { 'sub-rules': { example: ['RULE-SET,missing,REJECT'] } },
      { dns: { 'fake-ip-filter': ['RULE-SET,missing,real-ip'] } },
      { dns: { 'nameserver-policy': { 'rule-set:known,missing': ['rcode://success'] } } },
      { sniffer: { 'skip-domain': ['rule-set:known,missing'] } },
    ]) assert.throws(() => validateProviderReferences({ 'rule-providers': { known: {} }, ...field }), /Missing rule provider definition: missing/);
  });
  test('Unconfigured and invalid publication repositories fail clearly', () => {
    const file = path.join(dir, 'config/project.json');
    const originalProject = fs.readFileSync(file, 'utf8');
    try {
      for (const project of [null, { repository: null, branch: 'main' }, { repository: 'https://github.com/example/config', branch: 'main' }, { repository: '../config', branch: 'main' }, { repository: 'example/..', branch: 'main' }, { repository: 'example/config', branch: '../main' }, { repository: 'example/config', branch: null }]) {
        fs.writeFileSync(file, JSON.stringify(project));
        assert.throws(() => generate(dir), /Invalid publication repository or branch/);
      }
    } finally { fs.writeFileSync(file, originalProject); }
  });
  const QuickJS = await getQuickJS();
  const mixed = fixture();
  mixed.proxies.forEach((proxy, i) => { proxy.name = ['TW 0.5x', 'US 1.2x', 'JP 高倍', 'US 1x'][i]; });
  mixed.dns = { 'proxy-server-nameserver': ['223.5.5.5'] };
  for (const options of [{}, { OneDrive: false }, { DLsite: false }, { AI固定出口: false }, { Microsoft: false }, { DNS跟随服务: false }]) {
    const ctx = QuickJS.newContext();
    try {
      const result = ctx.evalCode(code + '\nObject.assign(ruleOptionsEnable,' + JSON.stringify(options) + ');\nJSON.stringify(' + JSON.stringify([input, mixed]) + '.map(main));');
      if (result.error) { const error = ctx.dump(result.error); result.error.dispose(); throw new Error(JSON.stringify(error)); }
      const output = JSON.parse(ctx.dump(result.value)); result.value.dispose();
      assert.deepEqual(output, [input, mixed].map(item => evaluate(code, item, options))); count += output.length;
    } finally { ctx.dispose(); }
  }
  console.log('Script/build checks: ' + count + ' passed (including 12 Node/QuickJS comparisons).');
}
fs.mkdirSync(path.join(root, '.test-runtime'), { recursive: true });
main().catch(error => { console.error(error.stack); process.exitCode = 1; });
