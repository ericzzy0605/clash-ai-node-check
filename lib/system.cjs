'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const YAML = require('yaml');

const clean = value => String(value ?? '').replace(/[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g, ' ').slice(0, 180);
const exists = file => { try { return fs.statSync(file).isFile(); } catch { return false; } };
const isMetadataNode = p => /^(?:剩余流量|流量剩余|套餐到期|到期时间|订阅到期|traffic remaining|remaining traffic|expire(?:s|d)?)[：:\s]/i.test(String(p.name || ''));
function readYaml(file) {
  if (fs.statSync(file).size > 32 * 1024 * 1024) throw Error('配置超过 32 MB，未读取');
  return YAML.parse(fs.readFileSync(file, 'utf8'), { maxAliasCount: 100 }) || {};
}
function run(file, args, { timeout = 15000, signal, maxBytes = 3 * 1024 * 1024 } = {}) {
  return new Promise(resolve => {
    if (signal?.aborted) return resolve({ code: 130, stdout: '', stderr: '' });
    let child, out = [], err = [], bytes = 0, timedOut = false, overflow = false;
    try { child = spawn(file, args, { windowsHide: true, shell: false, stdio: ['ignore', 'pipe', 'pipe'] }); }
    catch { return resolve({ code: 127, stdout: '', stderr: '' }); }
    const stop = () => child.kill();
    const timer = setTimeout(() => { timedOut = true; stop(); }, timeout);
    signal?.addEventListener('abort', stop, { once: true });
    child.stdout.on('data', b => { bytes += b.length; if (bytes <= maxBytes) out.push(b); else { overflow = true; stop(); } });
    child.stderr.on('data', b => { if (err.reduce((n, x) => n + x.length, 0) < 8000) err.push(b); });
    let done = false;
    const finish = code => {
      if (done) return; done = true; clearTimeout(timer); signal?.removeEventListener('abort', stop);
      resolve({ code: signal?.aborted ? 130 : timedOut ? 124 : overflow ? 125 : code ?? 1,
        stdout: Buffer.concat(out).toString('utf8'), stderr: Buffer.concat(err).toString('utf8') });
    };
    child.on('error', () => finish(127)); child.on('close', finish);
  });
}
async function platformInfo() {
  if (process.platform !== 'win32') return { executables: [], interfaces: [] };
  const script = "$ErrorActionPreference='SilentlyContinue'; $e=@(Get-CimInstance Win32_Process -Filter \"Name='clash-verge.exe' OR Name='verge-mihomo.exe' OR Name='mihomo.exe'\" | ForEach-Object ExecutablePath | Select-Object -Unique); $a=@(Get-NetAdapter -Physical | Where-Object Status -eq Up); $r=@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0'); $n=@($a | Where-Object { $r.InterfaceIndex -contains $_.InterfaceIndex } | ForEach-Object Name); @{executables=$e;interfaces=$n} | ConvertTo-Json -Compress";
  const result = await run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], { timeout: 12000 });
  try { return JSON.parse(result.stdout); } catch { return { executables: [], interfaces: [] }; }
}
function rootCandidates(info) {
  const candidates = [];
  for (const base of [process.env.APPDATA, process.env.LOCALAPPDATA, path.join(os.homedir(), 'Library', 'Application Support'),
    process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config')].filter(Boolean)) {
    for (const id of ['io.github.clash-verge-rev.clash-verge-rev', 'io.github.clash_verge_rev.clash_verge_rev', 'io.github.clash-verge.clash-verge', 'clash-verge', 'clash-verge-rev']) candidates.push(path.join(base, id));
  }
  for (const exe of info.executables || []) {
    const dir = path.dirname(exe);
    for (const sub of ['data', '.config', 'resources', 'resources/data', 'data/config']) candidates.push(path.join(dir, sub));
  }
  return [...new Set(candidates.map(x => path.resolve(x)))].filter(x => exists(path.join(x, 'profiles.yaml')) || exists(path.join(x, 'clash-verge.yaml')));
}
function coreCandidates(info, roots) {
  const exe = process.platform === 'win32' ? '.exe' : '';
  const dirs = [path.join(process.env.ProgramFiles || 'C:\\Program Files', 'Clash Verge'),
    path.join(process.env.LOCALAPPDATA || os.homedir(), 'Programs', 'Clash Verge'),
    '/Applications/Clash Verge.app/Contents/MacOS', '/Applications/Clash Verge.app/Contents/Resources', '/usr/bin', '/usr/local/bin'];
  for (const x of info.executables || []) dirs.unshift(path.dirname(x));
  for (const root of roots) dirs.push(root, path.join(root, 'resources'));
  return dirs.flatMap(d => ['verge-mihomo', 'mihomo', 'verge-mihomo-alpha'].map(n => path.join(d, n + exe)));
}
function loadProfile(file, root, name, id, current, source) {
  const config = readYaml(file);
  const proxies = [...(Array.isArray(config.proxies) ? config.proxies : [])];
  const warnings = [];
  const providerNames = {};
  for (const [providerName, spec] of Object.entries(config['proxy-providers'] || {})) {
    let payload = Array.isArray(spec.payload) ? spec.payload : null;
    if (!payload && typeof spec.path === 'string') {
      const candidates = path.isAbsolute(spec.path) ? [spec.path] : [path.resolve(root, spec.path), path.resolve(path.dirname(file), spec.path)];
      const cached = candidates.find(exists);
      if (cached) { try { payload = readYaml(cached).proxies; } catch { warnings.push('一个节点提供器缓存无法解析'); } }
    }
    if (!Array.isArray(payload)) { warnings.push('节点提供器 ' + clean(providerName) + ' 无本地缓存，请先在 Clash 更新'); continue; }
    providerNames[providerName] = payload.filter(x => x && typeof x.name === 'string').map(x => x.name);
    proxies.push(...payload);
  }
  const names = new Set();
  const normalized = [];
  for (const p of proxies) {
    if (!p || typeof p.name !== 'string' || typeof p.type !== 'string') continue;
    if (names.has(p.name)) { warnings.push('重复节点名：' + clean(p.name) + '，只检测首个定义'); continue; }
    names.add(p.name); normalized.push(p);
  }
  if (!current && source?.option?.script) warnings.push('非当前订阅使用已下载的原始配置，不执行其 JavaScript 覆写');
  return { id, name: clean(name), current, root, file, config, proxies: normalized, providerNames, warnings };
}
function discoverProfiles(roots, standalone = []) {
  const profiles = [], warnings = [];
  for (const root of roots) {
    const metadata = path.join(root, 'profiles.yaml');
    const runtime = path.join(root, 'clash-verge.yaml');
    try {
      if (!exists(metadata)) { profiles.push(loadProfile(runtime, root, '当前配置', root + ':runtime', true)); continue; }
      const index = readYaml(metadata);
      for (const item of index.items || []) {
        if (!['remote', 'local'].includes(item.type)) continue;
        const current = item.uid === index.current;
        const base = path.join(root, 'profiles');
        const original = path.resolve(base, String(item.file || item.uid + '.yaml'));
        if (!original.startsWith(base + path.sep)) { warnings.push('跳过目录外的订阅文件'); continue; }
        const file = current && exists(runtime) ? runtime : original;
        try { profiles.push(loadProfile(file, root, item.name || item.uid, root + ':' + item.uid, current, item)); }
        catch { warnings.push('订阅 ' + clean(item.name || item.uid) + ' 未下载或配置无法解析'); }
      }
    } catch { warnings.push('一个 Clash 配置目录无法解析，可用 --root 指定正确目录'); }
  }
  for (const input of standalone) {
    const file = path.resolve(input);
    try { profiles.push(loadProfile(file, path.dirname(file), path.basename(file), file, false)); }
    catch { warnings.push('指定的 YAML 无法读取或解析'); }
  }
  return { profiles, warnings };
}
function fingerprintRoots(roots) {
  const result = {};
  const add = file => { if (exists(file)) result[file] = crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex'); };
  for (const root of roots) {
    for (const name of ['config.yaml', 'clash-verge.yaml', 'verge.yaml', 'dns_config.yaml', 'profiles.yaml']) add(path.join(root, name));
    const folder = path.join(root, 'profiles');
    if (fs.existsSync(folder)) for (const file of fs.readdirSync(folder)) if (/\.(yaml|yml|js)$/i.test(file)) add(path.join(folder, file));
  }
  return result;
}
async function controllerSnapshot(root) {
  try {
    const cfg = readYaml(path.join(root, 'clash-verge.yaml'));
    if (!/^(127\.0\.0\.1|localhost):\d+$/.test(cfg['external-controller'] || '')) return null;
    const data = await new Promise((resolve, reject) => {
      const req = http.get('http://' + cfg['external-controller'] + '/proxies', { timeout: 2000, headers: { Authorization: 'Bearer ' + (cfg.secret || '') } }, res => {
        let body = ''; res.on('data', chunk => { body += chunk; if (body.length > 8e6) req.destroy(); });
        res.on('end', () => { try { resolve(JSON.parse(body)); } catch { reject(Error('response')); } });
      }); req.on('error', reject); req.on('timeout', () => req.destroy());
    });
    return Object.fromEntries(Object.entries(data.proxies || {}).filter(([,p]) => p.type === 'Selector').map(([name,p]) => [name,p.now]));
  } catch { return null; }
}
module.exports = { clean, exists, isMetadataNode, readYaml, run, platformInfo, rootCandidates, coreCandidates, loadProfile, discoverProfiles, fingerprintRoots, controllerSnapshot };
