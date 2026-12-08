'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const crypto = require('node:crypto');
const { fork } = require('node:child_process');
const YAML = require('yaml');
const { run } = require('./system.cjs');

const BUILTIN = new Set(['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE']);
function prepareNode(profile, selected, iface, port, selections = {}, proxyAuth = '', ipv6 = false) {
  const nodes = new Map(profile.proxies.map(p => [p.name, p]));
  const groups = new Map((profile.config['proxy-groups'] || []).map(g => [g.name, g]));
  const used = new Map(), visiting = new Set();
  let chained = false;
  function resolve(name) {
    if (BUILTIN.has(name)) return name;
    if (visiting.has(name)) throw Error('链式代理存在循环');
    if (used.has(name)) return name;
    visiting.add(name);
    if (groups.has(name)) {
      const group = groups.get(name);
      const candidates = [...(group.proxies || []), ...(group.use || []).flatMap(p => profile.providerNames[p] || [])];
      const chosen = selections[name] && candidates.includes(selections[name]) ? selections[name] : candidates[0];
      if (!chosen) throw Error('链式代理依赖的分组没有可用节点');
      const result = resolve(chosen); visiting.delete(name); return result;
    }
    const original = nodes.get(name);
    if (!original) throw Error('链式代理依赖缺失');
    const p = structuredClone(original);
    if (p.plugin && !['obfs', 'v2ray-plugin', 'shadow-tls', 'restls'].includes(p.plugin)) throw Error('需要外部插件，未执行');
    // Drop interface constraints from another machine; apply the chosen physical interface.
    delete p['interface-name']; delete p['routing-mark'];
    if (p['dialer-proxy']) { chained = true; p['dialer-proxy'] = resolve(p['dialer-proxy']); }
    // Certificate/key files are resolved relative to the original config, never copied to results.
    for (const key of ['private-key-path', 'certificate-path']) if (p[key] && !path.isAbsolute(p[key])) p[key] = path.resolve(profile.root, p[key]);
    used.set(name, p); visiting.delete(name); return name;
  }
  resolve(selected.name);
  const config = {
    'mixed-port': 0, port: 0, 'socks-port': 0, 'redir-port': 0, 'tproxy-port': 0,
    'allow-lan': false, 'bind-address': '127.0.0.1', mode: 'rule', ipv6,
    'log-level': 'silent', 'external-controller': '', 'external-controller-unix': '',
    'external-controller-pipe': '', 'geo-auto-update': false,
    profile: { 'store-selected': false, 'store-fake-ip': false },
    tun: { enable: false }, sniffer: { enable: false },
    dns: { enable: true, ipv6, 'enhanced-mode': 'redir-host',
      'default-nameserver': ['223.5.5.5', '1.1.1.1'],
      nameserver: ['https://dns.alidns.com/dns-query', 'https://1.1.1.1/dns-query'] },
    proxies: [...used.values()], 'proxy-groups': [], rules: ['MATCH,REJECT'],
    listeners: [{ name: 'node-check', type: 'mixed', listen: '127.0.0.1', port, udp: false, proxy: selected.name }]
  };
  if (proxyAuth) config.listeners[0].users = [{ username: 'check', password: proxyAuth }];
  if (iface) config['interface-name'] = iface;
  return { config, chained };
}
async function freePort() {
  const server = net.createServer();
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  const port = server.address().port;
  await new Promise(resolve => server.close(resolve)); return port;
}
async function probePort(port) {
  return new Promise(resolve => {
    const socket = net.connect({ host: '127.0.0.1', port });
    const end = ok => { socket.destroy(); resolve(ok); };
    socket.setTimeout(300); socket.once('connect', () => end(true)); socket.once('error', () => end(false)); socket.once('timeout', () => end(false));
  });
}
function prepareBatch(profile, nodes, iface, ports, selections = {}, proxyAuth = '', ipv6 = false) {
  if (!nodes.length || nodes.length > 32 || nodes.length !== ports.length || new Set(ports).size !== ports.length) throw Error('批次或端口数量无效');
  const proxies = new Map(), endpoints = new Map(), errors = [];
  let config;
  for (let i = 0; i < nodes.length; i++) {
    const node = nodes[i];
    try {
      const prepared = prepareNode(profile, node, iface, ports[i], selections, proxyAuth, ipv6);
      if (!config) config = { ...prepared.config, proxies: [], listeners: [] };
      for (const proxy of prepared.config.proxies) proxies.set(proxy.name, proxy);
      config.listeners.push({ ...prepared.config.listeners[0], name: 'node-check-' + i });
      endpoints.set(node.name, { port: ports[i], chained: prepared.chained });
    } catch (error) { errors.push({ node, error: error.message }); }
  }
  if (config) config.proxies = [...proxies.values()];
  return { config, endpoints, errors };
}
async function reservePorts(count) {
  const servers = [];
  const close = async () => { await Promise.all(servers.map(s => new Promise(resolve => s.listening ? s.close(resolve) : resolve()))); };
  try {
    for (let i = 0; i < count; i++) {
      const server = net.createServer(); servers.push(server);
      await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
    }
    return { ports: servers.map(s => s.address().port), close };
  } catch (error) { await close(); throw error; }
}
async function startIsolatedBatch(core, profile, nodes, iface, signal, selections, ipv6 = false) {
  if (signal.aborted) throw Error('已取消');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'clash-ai-check-'));
  let runner, lease, cleanup;
  try {
    lease = await reservePorts(nodes.length);
    const proxyAuth = crypto.randomBytes(24).toString('hex');
    let batch = prepareBatch(profile, nodes, iface, lease.ports, selections, proxyAuth, ipv6);
    const file = path.join(dir, 'config.yaml');
    const validate = async config => {
      if (signal.aborted) throw Error('已取消');
      fs.writeFileSync(file, YAML.stringify(config), { mode: 0o600 });
      return (await run(core, ['-t', '-d', dir, '-f', file], { signal, timeout: 12000 })).code === 0;
    };
    if (batch.config && !await validate(batch.config)) {
      // Only fall back to per-node validation when a mixed batch is incompatible.
      // A single unsupported protocol must not hide every other node in the subscription.
      const valid = [], ports = [], errors = [...batch.errors];
      for (const node of nodes.filter(n => batch.endpoints.has(n.name))) {
        const port = batch.endpoints.get(node.name).port;
        const one = prepareNode(profile, node, iface, port, selections, proxyAuth, ipv6);
        if (await validate(one.config)) { valid.push(node); ports.push(port); }
        else errors.push({ node, error: '当前内核不支持该节点配置' });
      }
      if (signal.aborted) throw Error('已取消');
      batch = valid.length ? prepareBatch(profile, valid, iface, ports, selections, proxyAuth, ipv6) : { config: null, endpoints: new Map(), errors: [] };
      batch.errors.push(...errors);
      if (batch.config && !await validate(batch.config)) throw Error('独立批次配置校验失败');
    }
    if (signal.aborted) throw Error('已取消');
    if (!batch.config) {
      await lease.close(); fs.rmSync(dir, { recursive: true, force: true });
      return { endpoints: batch.endpoints, errors: batch.errors, close: async () => {} };
    }
    await lease.close();
    // A detached guardian survives Windows terminating the CLI's process job;
    // its IPC disconnect handler can then remove the private config and stop its core.
    runner = fork(path.join(__dirname, 'runner.cjs'), [core, dir, file], { windowsHide: true, detached: true, stdio: ['ignore', 'ignore', 'ignore', 'ipc'] });
    let exited = false;
    runner.on('error', () => { exited = true; }); runner.on('exit', () => { exited = true; });
    const closed = new Promise(resolve => runner.once('exit', resolve));
    const heartbeat = setInterval(() => { if (runner.connected) runner.send('heartbeat', () => {}); }, 5000);
    let stopping;
    const close = () => stopping ||= (async () => {
      clearInterval(heartbeat);
      if (runner.connected) { try { runner.send('stop'); } catch {} }
      if (!exited) {
        let timer;
        await Promise.race([closed, new Promise(resolve => { timer = setTimeout(resolve, 4000); })]);
        clearTimeout(timer);
      }
      if (!exited) runner.kill();
      signal.removeEventListener('abort', abort);
      fs.rmSync(dir, { recursive: true, force: true, maxRetries: 12, retryDelay: 100 });
    })();
    cleanup = close;
    const abort = () => { void close(); };
    signal.addEventListener('abort', abort, { once: true });
    let ready = false;
    for (let i = 0; i < 80 && !signal.aborted && !exited; i++) {
      if ((await Promise.all([...batch.endpoints.values()].map(e => probePort(e.port)))).every(Boolean)) { ready = true; break; }
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    if (!ready) { await close(); throw Error(signal.aborted ? '已取消' : '独立检测内核启动失败'); }
    return { dir, close, pid: runner.pid, proxyAuth, endpoints: batch.endpoints, errors: batch.errors, isRunning: () => !exited };
  } catch (error) {
    await lease?.close();
    if (cleanup) await cleanup();
    if (!runner) fs.rmSync(dir, { recursive: true, force: true });
    throw error;
  }
}
async function startIsolated(core, profile, node, iface, signal, selections, ipv6 = false) {
  const batch = await startIsolatedBatch(core, profile, [node], iface, signal, selections, ipv6);
  const endpoint = batch.endpoints.get(node.name);
  if (!endpoint) { await batch.close(); throw Error(batch.errors[0]?.error || '节点不可检测'); }
  return { ...batch, ...endpoint };
}
module.exports = { prepareNode, prepareBatch, startIsolatedBatch, startIsolated, freePort };
