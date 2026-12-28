// SPDX-License-Identifier: AGPL-3.0-only
// Exercise the installed (and, on macOS, signed) helper. A version check
// doesn't initialize the embedded EasyTier WebAssembly engine.
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { dirname, join } from 'node:path';

const exe = join(dirname(process.execPath), 'sendshuttle-mesh' + (process.platform === 'win32' ? '.exe' : ''));
const session = randomBytes(8).toString('hex');
const payloads = [randomBytes(16384), randomBytes(16384)];
const start = performance.now();
const log = (...args) => console.log(Math.round(performance.now() - start) + ' ms', ...args);
const peers = [];
const codes = [], opened = [], verified = [];
const stages = [new Set(), new Set()];
let finished = false;
const deadline = setTimeout(() => finish('本机握手超时'), 30_000);

function finish(reason) {
  if (finished) return;
  finished = true;
  clearTimeout(deadline);
  process.exitCode = reason ? 1 : 0;
  log(reason || '包内 EasyTier 双向传输校验通过');
  for (const p of peers) {
    if (p.exitCode !== null || p.signalCode) continue;
    p.stdin.end();
    setTimeout(() => {
      if (p.exitCode === null && !p.signalCode) p.kill();
    }, 2500).unref();
  }
}

function send(i, payload, kind = 0) {
  if (finished) return;
  const body = kind === 0 ? Buffer.from(JSON.stringify(payload)) : payload;
  const header = Buffer.alloc(21);
  header.writeUInt32BE(body.length);
  header[4] = kind;
  header.write(session, 5, 'ascii');
  peers[i].stdin.write(Buffer.concat([header, body]));
}

function event(i, kind, buf) {
  if (kind === 2) {
    if (!opened[i] || !buf.equals(payloads[1 - i])) return finish('双向数据不一致');
    verified[i] = true;
    if (verified[0] && verified[1]) finish();
    return;
  }
  if (kind !== 0) return finish('意外的 IPC 类型');
  const msg = JSON.parse(buf);
  if (msg.kind === 'diagnostic') {
    const { stage, helperMs } = msg.fields;
    if (!Number.isInteger(helperMs) || /127\.0\.0\.1|"(?:certificate|password|key|sas|payload)":/i.test(JSON.stringify(msg.fields))) {
      return finish('组网诊断格式或脱敏异常');
    }
    if (stage === 'identity') {
      const expected = process.platform === 'darwin' ? 'interpreter' : 'auto';
      if (msg.fields.wasmRuntime !== expected) return finish(i + ' EasyTier 运行模式不符，预期 ' + expected);
      log(i, 'EasyTier WebAssembly', expected);
    }
    stages[i].add(stage);
    if (stage === 'failed') return finish(i + ' 建链失败 ' + msg.fields.previous + ' / ' + msg.fields.failure);
  } else if (msg.kind === 'signal') {
    const hello = msg.data.hello;
    if (msg.data.kind === 'mesh' && hello?.engineReady) {
      if (i !== 0 || !stages[i].has('endpoint-warmed') || Object.keys(hello).length !== 1) {
        return finish('监听端的引擎就绪信号异常');
      }
      send(1, { op: 'signal', hello });
      return;
    }
    if (msg.data.kind !== 'mesh' || !hello?.ice?.candidates?.length ||
        hello.ice.candidates.some(c => c.split(' ')[4] !== '127.0.0.1' || !c.includes(' typ host'))) {
      return finish('发现非回环候选，已停止');
    }
    log(i, '已准备本机回环候选');
    send(1 - i, { op: 'signal', hello });
  } else if (msg.kind === 'pair') {
    log(i, 'EasyTier 与 TLS 已建立');
    codes[i] = msg.sas;
    if (codes[0] && codes[1]) {
      if (codes[0] !== codes[1]) return finish('回环配对失败');
      for (const j of [0, 1]) send(j, { op: 'confirm', accept: true });
    }
  } else if (msg.kind === 'state' && msg.state === 'open') {
    for (const stage of ['identity', 'ice-result', 'direct-sync', 'endpoint-engine', 'virtual-tcp', 'tls', 'confirm', 'ready']) {
      if (!stages[i].has(stage)) return finish(i + ' 缺少建链诊断 ' + stage);
    }
    opened[i] = true;
    if (opened[0] && opened[1]) for (const j of [0, 1]) send(j, payloads[j], 2);
  } else if (msg.kind === 'error') {
    finish(i + ' 会话关闭 ' + msg.reason);
  } else finish('意外的组件状态');
}

log('SendShuttle EasyTier 离线自测', process.platform, process.arch);
for (const i of [0, 1]) {
  const p = spawn(exe, [], { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
  peers.push(p);
  let tail = Buffer.alloc(0), hint = '';
  p.stderr.on('data', b => {
    const m = b.toString().match(/panic:|fatal error:|SIGBUS|SIGSEGV|SIGILL|SIGABRT|signal: killed|out of memory/i);
    if (m && !hint) hint = m[0];
  });
  p.on('error', e => finish('组件无法运行 ' + e.code));
  p.stdin.on('error', e => { if (e.code !== 'EPIPE') finish('写入失败 ' + e.code); });
  p.on('close', (code, signal) => finish(i + ' 进程退出 ' + (signal || code) + ' ' + hint));
  p.stdout.on('data', b => {
    tail = Buffer.concat([tail, b]);
    while (!finished && tail.length >= 21) {
      const n = tail.readUInt32BE();
      if (!n || n > 65536 || tail.subarray(5, 21).toString() !== session) return finish('进程帧异常');
      if (tail.length < 21 + n) break;
      event(i, tail[4], tail.subarray(21, 21 + n));
      tail = tail.subarray(21 + n);
    }
  });
}
for (const i of [0, 1]) send(i, {
  op: 'open', engine: 'easytier', diagnostics: true, server: i === 0, options: { bind: '127.0.0.1', stun: [], ports: [0, 0] },
});
