'use strict';
// This guardian owns only its own child. IPC closure also cleans up after a force-closed CLI.
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const [core, dir, file] = process.argv.slice(2);
if (!process.send || !core || !dir || !file) process.exit(1);
if (path.dirname(path.resolve(dir)) !== path.resolve(os.tmpdir()) || !path.basename(dir).startsWith('clash-ai-check-') || path.resolve(file) !== path.join(path.resolve(dir), 'config.yaml')) process.exit(1);
let stopped = false, cleaning = false, child;
function cleanup() {
  if (cleaning) return; cleaning = true;
  try { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 12, retryDelay: 100 }); } catch {}
  process.exit(0);
}
function stop() {
  if (stopped) return; stopped = true;
  if (child && child.exitCode === null) { child.kill(); setTimeout(cleanup, 2500).unref(); }
  else cleanup();
}
let lastHeartbeat = Date.now();
process.on('disconnect', stop); process.on('message', x => { if (x === 'stop') stop(); else if (x === 'heartbeat') lastHeartbeat = Date.now(); });
process.on('SIGINT', stop); process.on('SIGTERM', stop);
child = spawn(core, ['-d', dir, '-f', file], { windowsHide: true, shell: false, stdio: 'ignore' });
child.on('error', cleanup); child.on('close', cleanup);
// Allow long healthy batches, but stop an orphaned or frozen detector promptly.
setInterval(() => { if (Date.now() - lastHeartbeat > 30000) stop(); }, 5000).unref();
