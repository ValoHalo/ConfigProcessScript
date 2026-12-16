#!/usr/bin/env node
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const root = path.resolve(__dirname, '..');

function personalList(text, name, types) {
  const lines = text.split(/\r?\n/).map(s => s.trim()).filter(s => s && !s.startsWith('#'));
  const seen = new Set();
  return lines.map(line => {
    const parts = line.split(',');
    if (parts.length !== 2 || !types.includes(parts[0]) || /[\x00-\x20,]/.test(parts[1])) throw new Error(name + ': invalid typed rule ' + line);
    if (parts[0] !== 'PROCESS-NAME' && !/^[a-z0-9.-]+$/i.test(parts[1])) throw new Error(name + ': invalid domain');
    if (seen.has(line)) throw new Error(name + ': duplicate rule ' + line);
    seen.add(line);
    return line;
  });
}

function bettboxOptions(settings, applications) {
  const options = applications.filter(app => !app.existingGroup).map(app => [app.name, app.enabled, app.name + ' 独立分流']);
  options.push(
    ['DLsite', settings.dlsite.enabled, 'DLsite 独立分流，默认日本'],
    ['AI固定出口', settings.ai.enabled, 'AI 默认按' + settings.ai.regions.join('、') + '的顺序选用已有地区分组，也可手选节点；没有对应分组时跟随代理连接'],
    ['DNS跟随服务', true, '应用域名解析跟随所选出口，FCM 始终用直连 DNS'],
  );
  if (new Set(options.map(([key]) => key)).size !== options.length) throw new Error('Duplicate Bettbox option name');
  const lines = options.map(([key, value, description]) => {
    if (!/^[$_\p{ID_Start}][$_\u200c\u200d\p{ID_Continue}]*$/u.test(key) || typeof value !== 'boolean') throw new Error('Invalid Bettbox option: ' + key);
    return '  ' + key + ': ' + value + ', // ' + description;
  });
  return [
    '// Bettbox 自定义开关：true 启用，false 关闭。',
    'const Compatible_With_Bettbox = { ruleOptionsEnable: true, policyGroupOptions: ' + JSON.stringify(options.filter(([name]) => !['AI固定出口', 'DNS跟随服务'].includes(name)).map(([name]) => name)) + ' };',
    'const ruleOptionsEnable = {', ...lines, '};',
  ].join('\n');
}

function generate(projectRoot = root) {
  const read = file => fs.readFileSync(path.join(projectRoot, file), 'utf8');
  const settings = JSON.parse(read('Rules/personal/settings.json'));
  const applications = JSON.parse(read('config/app-groups.json'));
  if (!Array.isArray(applications) || new Set(applications.map(app => app.name)).size !== applications.length) throw new Error('Invalid application group definitions');
  for (const app of applications) {
    if (!app || typeof app.name !== 'string' || !app.name || /[,#&\r\n]/.test(app.name) || typeof app.enabled !== 'boolean' || typeof app.defaultGroup !== 'string' || !/^[a-z0-9_-]+$/.test(app.domain)) throw new Error('Invalid application group definition');
  }
  const { maxAutoRate, lowRateMax, urlTestTolerance } = settings.nodeGroups || {};
  if (!Number.isFinite(maxAutoRate) || maxAutoRate <= 0) throw new Error('Invalid nodeGroups.maxAutoRate');
  if (!Number.isFinite(lowRateMax) || lowRateMax < 0 || lowRateMax > maxAutoRate) throw new Error('Invalid nodeGroups.lowRateMax');
  if (!Number.isInteger(urlTestTolerance) || urlTestTolerance < 0 || urlTestTolerance > 65535) throw new Error('Invalid nodeGroups.urlTestTolerance');
  if (settings.dns?.ecsMode && !['resolver-default', 'upstream'].includes(settings.dns.ecsMode)) throw new Error('Invalid DNS ECS mode');
  for (const key of ['direct', 'proxy', 'general']) {
    const resolvers = settings.dns?.[key];
    if (!Array.isArray(resolvers) || ((key === 'direct' || key === 'proxy') && !resolvers.length)) throw new Error('Invalid DNS resolver list: ' + key);
    for (const resolver of resolvers) {
      let parsed;
      try { parsed = new URL(resolver); } catch { throw new Error('Invalid DNS resolver in ' + key); }
      if (typeof resolver !== 'string' || parsed.protocol !== 'https:' || parsed.username || parsed.password || !parsed.hostname || /\s/.test(resolver)) throw new Error('Invalid DoH resolver in ' + key);
    }
  }
  if (!Array.isArray(settings.ai?.regions) || typeof settings.dlsite?.defaultGroup !== 'string') throw new Error('Invalid personal service settings');
  const data = {};
  for (const [name, types] of Object.entries({ 'microsoft-direct': ['DOMAIN'], 'academic-direct': ['DOMAIN-SUFFIX'], 'extra-direct': ['DOMAIN', 'DOMAIN-SUFFIX'], downloads: ['DOMAIN'], onedrive: ['DOMAIN', 'DOMAIN-SUFFIX'] })) data[name] = personalList(read('Rules/personal/' + name + '.list'), name, types);
  const project = JSON.parse(read('config/project.json'));
  if (!project || typeof project !== 'object' || Array.isArray(project) || typeof project.repository !== 'string' || !/^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\/[A-Za-z0-9_.-]+$/.test(project.repository) || ['.', '..'].includes(project.repository.split('/')[1]) || typeof project.branch !== 'string' || !/^[A-Za-z0-9_./-]+$/.test(project.branch) || project.branch.includes('..') || project.branch.startsWith('/') || project.branch.endsWith('/') || project.branch.includes('//')) throw new Error('Invalid publication repository or branch in config/project.json; configure this repository before building');
  const rulesBaseUrl = `https://raw.githubusercontent.com/${project.repository}/${project.branch}/Rules/generated`;
  const manifest = JSON.parse(read('config/rule-sources.json'));
  if (!manifest.rulesets || typeof manifest.rulesets !== 'object' || Array.isArray(manifest.rulesets) || !Object.keys(manifest.rulesets).length) throw new Error('config/rule-sources.json must define published rulesets');
  const ids = Object.keys(manifest.rulesets);
  if (new Set(ids.map(id => id.toLowerCase())).size !== ids.length) throw new Error('Rule provider IDs must be unique ignoring case');
  // Keep old subscription URLs available without registering those sets in new clients.
  const providers = Object.fromEntries(Object.entries(manifest.rulesets).filter(([, rule]) => !rule?.publishOnly).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([id, rule]) => {
    if (!/^[a-z0-9][a-z0-9._!@-]*$/i.test(id) || id.endsWith('.') || /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(id) || !rule || !['domain', 'ipcidr'].includes(rule.behavior)) throw new Error('Invalid published rule provider: ' + id);
    return [id, { type: 'http', interval: 86400, proxy: '代理连接', behavior: rule.behavior, format: 'mrs', path: './rules/personal-' + id + '.mrs', url: rulesBaseUrl + '/' + rule.behavior + '/' + id + '.mrs' }];
  }));
  const source = [
    '// Generated by Tools/build-scripts.js. Edit src/ or Rules/personal/ and rebuild.',
    bettboxOptions(settings, applications),
    'const ruleProviderDefinitions = ' + JSON.stringify(providers, null, 2) + ';',
    'const applicationGroups = ' + JSON.stringify(applications, null, 2) + ';',
    read('src/base.js'),
    'const personalSettings = ' + JSON.stringify(settings, null, 2) + ';',
    'const personalLists = ' + JSON.stringify(data, null, 2) + ';',
    read('src/node-groups.js'),
    read('src/app-groups.js'),
    read('src/group-presentation.js'),
    read('src/dns-experience.js'),
    read('src/personal-dns.js'),
    read('src/personal.js'),
  ].join('\n\n').replace(/\r\n/g, '\n') + '\n';
  new vm.Script(source, { filename: 'mihomoScript.js' });
  const context = vm.createContext({});
  vm.runInContext(source + '\noutput = main({proxies: [{name: "JP build check", type: "ss", server: "node.example.net", port: 443, cipher: "aes-128-gcm", password: "fixture"}]});', context, { timeout: 4000 });
  validateProviderReferences(context.output);
  return source;
}

function validateProviderReferences(config) {
  const providers = config['rule-providers'] || {};
  function check(id, location) {
    if (!Object.prototype.hasOwnProperty.call(providers, id)) throw new Error('Missing rule provider definition: ' + id + ' (referenced by ' + location + ')');
  }
  function visit(value, location) {
    if (typeof value === 'string') {
      for (const match of value.matchAll(/RULE-SET,([^,()\s]+)/g)) check(match[1], location);
      for (const match of value.matchAll(/rule-set:([a-z0-9._!@,-]+)/gi)) for (const id of match[1].split(',')) check(id, location);
    } else if (Array.isArray(value)) {
      value.forEach((item, index) => visit(item, location + '[' + index + ']'));
    } else if (value && typeof value === 'object') {
      for (const [key, item] of Object.entries(value)) { visit(key, location); visit(item, location + '.' + key); }
    }
  }
  for (const key of ['rules', 'sub-rules', 'dns', 'sniffer']) visit(config[key], key);
}

function build({ projectRoot = root, check = false } = {}) {
  const source = generate(projectRoot), file = path.join(projectRoot, 'Script/mihomoScript.js');
  const previous = fs.existsSync(file) ? fs.readFileSync(file, 'utf8').replace(/\r\n/g, '\n') : '';
  if (source !== previous) {
    if (check) throw new Error('Generated script is stale; run npm run build');
    fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, source);
  }
  return source !== previous;
}
if (require.main === module) {
  try {
    const args = process.argv.slice(2);
    if (args.some(arg => arg !== '--check')) throw new Error('Usage: node Tools/build-scripts.js [--check]');
    const changed = build({ check: args.includes('--check') });
    console.log(args.includes('--check') ? 'Generated script matches sources.' : 'Built full script (' + (changed ? 'updated' : 'unchanged') + ').');
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}
module.exports = { generate, build, personalList, validateProviderReferences };
