#!/usr/bin/env node
'use strict';
const path = require('node:path');
const { clean, exists, isMetadataNode, run, platformInfo, rootCandidates, coreCandidates, discoverProfiles, fingerprintRoots, controllerSnapshot } = require('./lib/system.cjs');
const { startIsolatedBatch } = require('./lib/isolated.cjs');
const { checkNode } = require('./lib/probes.cjs');

function args(argv) {
  const out = { roots: [], configs: [], concurrency: 2, timeout: 6, limit: Infinity };
  const values = new Set(['root', 'config', 'core', 'profile', 'node', 'limit', 'timeout', 'concurrency', 'interface']);
  for (let i = 0; i < argv.length; i++) {
    const key = argv[i].replace(/^--/, '');
    if (['help', 'list', 'json', 'details', 'ipv6'].includes(key)) out[key] = true;
    else if (values.has(key)) {
      const value = argv[++i]; if (!value || value.startsWith('--')) throw Error('参数 --' + key + ' 缺少内容');
      if (key === 'root') out.roots.push(path.resolve(value));
      else if (key === 'config') out.configs.push(value);
      else out[key] = ['limit', 'timeout', 'concurrency'].includes(key) ? Number(value) : value;
    } else throw Error('未知参数：' + clean(argv[i]));
  }
  if (out.details && !argv.includes('--timeout')) out.timeout = 8;
  if (![1, 2].includes(out.concurrency)) throw Error('并发只支持 1 或 2，默认 2');
  if (!Number.isInteger(out.timeout) || out.timeout < 3 || out.timeout > 30) throw Error('超时请设为 3–30 秒');
  if (out.limit !== Infinity && (!Number.isInteger(out.limit) || out.limit < 1)) throw Error('limit 必须是正整数');
  return out;
}
function help() {
  console.log(`AI 节点检测 2.1 快速版 · 双击“检测节点.cmd”即可运行
仅读取本地订阅；使用独立内核；不切节点、不改规则、不重载主代理。

node check.cjs --list                 只列出订阅和全部节点
node check.cjs --profile 订阅名       只检测一个订阅（名称包含匹配）
node check.cjs --node 日本 --limit 2   只检测名称匹配的前两个节点
node check.cjs --details              完整检测：追加 Google 地区、API和IP数据库
node check.cjs --json                 输出 JSON 行，便于其他程序使用
node check.cjs --root "配置目录"       指定便携版/非标准配置目录，可重复
node check.cjs --config "订阅.yaml"   检测独立 Clash YAML，可重复
node check.cjs --core "mihomo路径"    指定已安装的 Mihomo 内核
node check.cjs --interface "WLAN"     指定物理出口网卡，避免 TUN 二次代理
node check.cjs --ipv6                 网络确有 IPv6 时，允许独立内核使用 IPv6
node check.cjs --timeout 6 --concurrency 2

地区来自出口检测服务，不能证明服务器物理位置。
不读取个人账号、个人 Cookie、API密钥；“网页可达”不等于模型已验证。`);
}
async function main(argv = process.argv.slice(2)) {
  const options = args(argv);
  if (options.help) return help();
  const say = message => { if (!options.json) console.log(message); };
  const emit = item => { if (options.json) console.log(JSON.stringify(item)); };
  say(`\nAI 节点检测 2.1 · ${options.details ? '详细检测' : '快速检测'} · 正在识别订阅…\n`);
  const info = await platformInfo();
  const roots = options.roots.length ? options.roots : rootCandidates(info);
  const { profiles, warnings } = discoverProfiles(roots, options.configs);
  const chosen = profiles.filter(p => !options.profile || options.profile === 'all' || p.name.includes(options.profile) || p.id === options.profile);
  for (const w of warnings) { say('提示：' + w); emit({ type: 'warning', message: w }); }
  if (!chosen.length) throw Error('没有找到订阅。请启动 Clash Verge，或使用 --root / --config 指定配置。');
  const jobs = [];
  for (const profile of chosen) {
    const metadata = profile.proxies.filter(isMetadataNode);
    const nodes = profile.proxies.filter(p => !isMetadataNode(p) && !['direct', 'reject', 'reject-drop', 'pass', 'dns'].includes(p.type.toLowerCase()));
    say(`订阅：${profile.name}${profile.current ? ' [当前]' : ''} · ${nodes.length} 个节点${metadata.length ? `（另有 ${metadata.length} 条套餐信息）` : ''}`);
    emit({ type: 'profile', name: profile.name, current: profile.current, nodeCount: nodes.length });
    for (const message of profile.warnings) { say('  提示：' + message); emit({ type: 'warning', profile: profile.name, message }); }
    if (options.list) for (const p of metadata) { say('  [套餐信息] ' + clean(p.name)); emit({type:'metadata',profile:profile.name,name:clean(p.name)}); }
    for (const node of nodes) {
      if (options.list) { say('  ' + clean(node.name) + ' [' + clean(node.type) + ']'); emit({ type: 'node', profile: profile.name, name: clean(node.name), protocol: clean(node.type) }); }
      if ((!options.node || node.name.includes(options.node)) && jobs.length < options.limit) jobs.push({ profile, node });
    }
  }
  if (options.list) return;
  if (!jobs.length) throw Error('没有符合筛选条件的节点');
  const core = options.core || process.env.CLASH_CHECK_CORE || coreCandidates(info, roots).find(exists);
  if (!core || !exists(core)) throw Error('未找到 Mihomo 内核，请使用 --core 指定；本工具不会下载或安装内核');
  const curl = process.platform === 'win32' ? path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'curl.exe') : 'curl';
  if ((await run(curl, ['-q', '--version'])).code !== 0) throw Error('未找到 curl，请先安装 curl');
  const iface = options.interface || (info.interfaces?.length === 1 ? info.interfaces[0] : '');
  if (process.platform === 'win32' && !iface) throw Error('无法唯一确定物理出口网卡；请加 --interface 网卡名，防止被当前 TUN 二次代理');
  if (iface && process.platform === 'win32' && !info.interfaces.includes(iface)) throw Error('指定的网卡不是已联网的物理网卡，请检查 --interface');
  if (process.platform !== 'win32' && !iface) throw Error('请加 --interface 指定物理网卡，例如 en0 / eth0，以避免当前 VPN/TUN 影响检测');
  say(`\n出口网卡：${clean(iface)} · ${options.ipv6 ? 'IPv4/IPv6' : 'IPv4'} · 并发 ${options.concurrency} · ${jobs.length} 个节点`);
  say('地区为出口识别结果；*网页可达仍需账号验证。Ctrl+C 可停止。\n');
  const baseline = fingerprintRoots(roots);
  const snapshots = new Map(await Promise.all(roots.map(async root => [root, await controllerSnapshot(root)])));
  const controller = new AbortController();
  const cancel = () => controller.abort();
  process.on('SIGINT', cancel); process.on('SIGTERM', cancel);
  const results = []; let completed = 0, coreStarts = 0;
  const startedAt = Date.now();
  function record(profile, node, result) {
      completed++;
      const item = { type: 'result', profile: profile.name, name: clean(node.name), protocol: clean(node.type), ...result };
      results.push(item); emit(item);
      const prefix = `[${completed}/${jobs.length}] ${item.name}`;
      if (item.error) say(prefix + ' | ' + item.error);
      else {
        say(prefix + ` | 出口 ${item.country || '?'}·${item.countryName} ${item.ip || ''}${options.details ? ' | Google ' + item.googleCountry : ''} | Gemini ${item.gemini.label} | Claude ${item.claude.label}`);
        if (options.details) {
          say(`  Gemini API：${item.gemini.api.label}（HTTP ${item.gemini.api.http}） · Claude API：${item.claude.api.label}（HTTP ${item.claude.api.http}）`);
          say(`  IP数据库：${item.ipDatabase.country || '?'} ${item.ipDatabase.city} ${item.ipDatabase.isp}`);
        }
        for (const note of item.notes) say('  提示：' + note);
      }
  }
  try {
    for (const profile of chosen) {
      const nodes = jobs.filter(j => j.profile === profile).map(j => j.node);
      for (let offset = 0; offset < nodes.length && !controller.signal.aborted; offset += 32) {
        const selected = nodes.slice(offset, offset + 32);
        let batch;
        try {
          batch = await startIsolatedBatch(core, profile, selected, iface, controller.signal, snapshots.get(profile.root) || {}, !!options.ipv6);
          if (batch.pid) coreStarts++;
          for (const entry of batch.errors) record(profile, entry.node, { error: clean(entry.error), modelVerified: false });
          const pending = selected.filter(n => batch.endpoints.has(n.name)); let next = 0;
          const worker = async () => {
            while (!controller.signal.aborted) {
              const node = pending[next++]; if (!node) return;
              const endpoint = batch.endpoints.get(node.name);
              let result;
              try {
                if (!batch.isRunning()) throw Error('独立检测进程已退出，未判定节点是否故障');
                result = await checkNode({ curl, port: endpoint.port, dir: batch.dir, proxyAuth: batch.proxyAuth, timeout: options.timeout, signal: controller.signal, details: options.details });
                if (!batch.isRunning()) throw Error('独立检测进程已退出，未判定节点是否故障');
                if (endpoint.chained) result.notes.push('链式代理：地区属于最终出口；依赖分组采用当前选项或首个节点');
              } catch (error) { result = { error: clean(error.message), modelVerified: false }; }
              if (!controller.signal.aborted) record(profile, node, result);
            }
          };
          const settled = await Promise.allSettled(Array.from({ length: options.concurrency }, worker));
          const failed = settled.find(x => x.status === 'rejected');
          if (failed) throw failed.reason;
        } catch (error) {
          if (!controller.signal.aborted) for (const node of selected) {
            if (!results.some(r => r.profile === profile.name && r.name === clean(node.name))) record(profile, node, { error: clean(error.message), modelVerified: false });
          }
        } finally { if (batch) await batch.close(); }
      }
    }
  }
  finally { process.removeListener('SIGINT', cancel); process.removeListener('SIGTERM', cancel); }
  const after = fingerprintRoots(roots);
  const unchanged = JSON.stringify(baseline) === JSON.stringify(after);
  const afterSnapshots = new Map(await Promise.all(roots.map(async root => [root, await controllerSnapshot(root)])));
  const comparable = [...snapshots.keys()].filter(root => snapshots.get(root) && afterSnapshots.get(root));
  const choicesUnchanged = comparable.every(root => JSON.stringify(snapshots.get(root)) === JSON.stringify(afterSnapshots.get(root)));
  const candidates = service => results.filter(r => ['reachable', 'login'].includes(r[service]?.web.state) && r[service]?.api.state !== 'region');
  say('\n────────────────────────');
  say(`${controller.signal.aborted ? '已停止' : '完成'}：${completed}/${jobs.length} 个 · ${Math.round((Date.now() - startedAt) / 1000)} 秒`);
  for (const service of ['gemini', 'claude']) {
    const list = candidates(service);
    say(`${service === 'gemini' ? 'Gemini' : 'Claude'} 网页初筛通过：${list.length ? list.map(r => r.name).join('、') : '暂无；验证拦截/未识别不能直接判定不可用'}`);
  }
  say(unchanged && choicesUnchanged ? '检查前后主代理配置和可读取的节点选择一致；独立检测进程已退出。' : '检测期间主代理配置或选择发生变化；本工具未写入或回滚这些变化。');
  say(options.details ? '结果不能保证账号、模型权限或 Antigravity 可用。' : '快速模式未检查 Google 地区和 API；需要时运行“详细检测.cmd”。网页可达仍需账号验证。');
  emit({ type: 'summary', completed, total: jobs.length, cancelled: controller.signal.aborted, configUnchanged: unchanged,
    choicesUnchanged: comparable.length ? choicesUnchanged : null, mode: options.details ? 'detailed' : 'quick', coreStarts, durationSeconds: (Date.now() - startedAt) / 1000, geminiCandidates: candidates('gemini').length, claudeCandidates: candidates('claude').length });
}
if (require.main === module) main().catch(error => { console.error('检测停止：' + clean(error.message)); process.exitCode = 1; });
module.exports = { args, main };
