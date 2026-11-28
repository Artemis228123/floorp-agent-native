/**
 * Hardened Local Warm IPC Daemon (Windows Named Pipe / Owner-Private Unix Domain Socket).
 * Security & Bounded-Memory Invariants:
 *  - On Unix, creates socket inside a 0o700 user-private runtime directory (never world-writable /tmp)
 *    with chmod 0o600, and probes existing sockets before stale cleanup (refuses to hijack a live listener!)
 *  - Optional per-session `authToken` verified via UTF-8 byte-length `timingSafeEqual`
 *  - Caps max concurrent clients (default 64) + idle socket timeout + per-line MAX_IPC_LINE_BYTES
 *  - Uses streaming `StringDecoder('utf8')` and serialized per-socket dispatch with pause/resume backpressure
 *  - `sendIpcRequest` rejects promptly on premature close/end and enforces MAX_IPC_LINE_BYTES
 */

import { timingSafeEqual } from 'node:crypto';
import { chmodSync, existsSync, lstatSync, mkdirSync, rmSync } from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { StringDecoder } from 'node:string_decoder';
import { clampFiniteInt, createErrorResponse, ERROR_CODES, MAX_IPC_LINE_BYTES } from '../protocol/schema.mjs';

function safeTokenEquals(expected, actual) {
  if (typeof actual !== 'string') return false;
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(actual, 'utf8');
  return a.length === b.length && timingSafeEqual(a, b);
}

export function defaultUnixRuntimeDir() {
  const xdg = process.env.XDG_RUNTIME_DIR;
  const base = xdg && xdg.trim()
    ? path.join(xdg, 'floorp-agent-native')
    : path.join(os.homedir(), '.local', 'state', 'floorp-agent-native');
  mkdirSync(base, { recursive: true, mode: 0o700 });
  try { chmodSync(base, 0o700); } catch {}
  return base;
}

export function defaultIpcEndpoint(sessionId = 'default') {
  const safe = String(sessionId).replace(/[^a-zA-Z0-9_-]/g, '-').slice(0, 48) || 'default';
  if (process.platform === 'win32') {
    return `\\\\.\\pipe\\floorp-agent-native-${safe}`;
  }
  return path.join(defaultUnixRuntimeDir(), `${safe}.sock`);
}

function probeLiveUnixSocket(socketPath, timeoutMs = 400) {
  return new Promise((resolve) => {
    const probe = net.createConnection(socketPath);
    const timer = setTimeout(() => {
      probe.destroy();
      resolve(false);
    }, timeoutMs);
    probe.once('connect', () => {
      clearTimeout(timer);
      probe.destroy();
      resolve(true);
    });
    probe.once('error', () => {
      clearTimeout(timer);
      probe.destroy();
      resolve(false);
    });
  });
}

export async function startIpcDaemon(runtime, options = {}) {
  const endpoint = options.endpoint ?? defaultIpcEndpoint(options.sessionId);
  const maxClients = clampFiniteInt(options.maxClients, 64, 1, 512, 'maxClients');
  const idleTimeoutMs = clampFiniteInt(options.idleTimeoutMs, 60_000, 1000, 600_000, 'idleTimeoutMs');
  const authToken = typeof options.authToken === 'string' && options.authToken.length > 0 ? options.authToken : null;

  if (process.platform !== 'win32') {
    const dir = path.dirname(endpoint);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    try { chmodSync(dir, 0o700); } catch {}

    if (existsSync(endpoint)) {
      const stat = lstatSync(endpoint);
      if (!stat.isSocket()) {
        throw new Error(`Refusing to remove non-socket path at IPC endpoint: ${endpoint}`);
      }
      if (typeof process.getuid === 'function' && stat.uid !== process.getuid()) {
        throw new Error(`Refusing to touch IPC socket owned by another UID: ${endpoint}`);
      }
      const alive = await probeLiveUnixSocket(endpoint);
      if (alive) {
        const err = new Error(`IPC endpoint is already occupied by a live daemon: ${endpoint}`);
        err.code = 'EADDRINUSE';
        throw err;
      }
      rmSync(endpoint, { force: true });
    }
  }

  const sockets = new Set();
  const server = net.createServer((socket) => {
    if (sockets.size >= maxClients) {
      socket.end(`${JSON.stringify(createErrorResponse(null, ERROR_CODES.MEMORY_LIMIT_EXCEEDED, 'IPC server max client limit reached'))}\n`);
      socket.destroy();
      return;
    }

    sockets.add(socket);
    socket.setTimeout(idleTimeoutMs);
    const decoder = new StringDecoder('utf8');
    let pendingText = '';
    const queue = [];
    let processing = false;
    let closed = false;

    const writeReply = (obj) => {
      if (closed || socket.destroyed) return;
      const ok = socket.write(`${JSON.stringify(obj)}\n`);
      if (!ok) {
        socket.pause();
        socket.once('drain', () => {
          if (!closed && !socket.destroyed && queue.length < 16) socket.resume();
        });
      }
    };

    const drainQueue = async () => {
      if (processing) return;
      processing = true;
      try {
        while (queue.length > 0 && !closed && !socket.destroyed) {
          const line = queue.shift();
          try {
            const msg = JSON.parse(line);
            if (authToken && !safeTokenEquals(authToken, msg?.authToken)) {
              writeReply(createErrorResponse(msg?.id ?? null, ERROR_CODES.AUTH_REQUIRED, 'Missing or invalid IPC authToken'));
              continue;
            }
            const reply = await runtime.handleJsonRpc(msg);
            writeReply(reply);
          } catch (err) {
            writeReply(createErrorResponse(null, ERROR_CODES.PARSE_ERROR, err instanceof Error ? err.message : 'Invalid JSON'));
          }
        }
      } finally {
        processing = false;
        if (!closed && !socket.destroyed && queue.length < 16) {
          socket.resume();
        }
      }
    };

    const onData = (chunk) => {
      pendingText += decoder.write(chunk);
      let nl;
      while ((nl = pendingText.indexOf('\n')) >= 0) {
        const line = pendingText.slice(0, nl).trim();
        pendingText = pendingText.slice(nl + 1);
        if (!line) continue;
        if (Buffer.byteLength(line, 'utf8') > MAX_IPC_LINE_BYTES) {
          writeReply(createErrorResponse(null, ERROR_CODES.MESSAGE_TOO_LARGE, 'IPC line exceeds max byte limit'));
          socket.destroy();
          return;
        }
        queue.push(line);
        if (queue.length >= 16) socket.pause();
      }
      if (Buffer.byteLength(pendingText, 'utf8') > MAX_IPC_LINE_BYTES) {
        writeReply(createErrorResponse(null, ERROR_CODES.MESSAGE_TOO_LARGE, 'IPC line exceeds max byte limit'));
        pendingText = '';
        socket.destroy();
        return;
      }
      void drainQueue();
    };

    const cleanup = () => {
      closed = true;
      socket.off('data', onData);
      pendingText = '';
      queue.length = 0;
      sockets.delete(socket);
    };

    socket.on('data', onData);
    socket.once('timeout', () => { socket.destroy(); cleanup(); });
    socket.once('close', cleanup);
    socket.once('error', cleanup);
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(endpoint, () => {
      server.off('error', reject);
      if (process.platform !== 'win32') {
        try { chmodSync(endpoint, 0o600); } catch {}
      }
      resolve();
    });
  });

  return {
    endpoint,
    authRequired: Boolean(authToken),
    getActiveClientCount() {
      return sockets.size;
    },
    async close() {
      for (const s of sockets) s.destroy();
      sockets.clear();
      await new Promise((resolve) => server.close(() => resolve()));
      if (process.platform !== 'win32') {
        try { rmSync(endpoint, { force: true }); } catch {}
      }
    },
  };
}

export async function sendIpcRequest(endpoint, request, options = {}) {
  const timeoutMs = typeof options === 'number'
    ? options
    : clampFiniteInt(options.timeoutMs, 10_000, 100, 120_000, 'timeoutMs');
  const authToken = typeof options === 'object' ? options.authToken : undefined;
  const payload = authToken ? { ...request, authToken } : request;

  return new Promise((resolve, reject) => {
    const socket = net.createConnection(endpoint);
    const decoder = new StringDecoder('utf8');
    let buf = '';
    let settled = false;

    const timer = setTimeout(() => {
      finish(new Error(`IPC request timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      if (err) reject(err);
      else resolve(val);
    };

    socket.once('error', (err) => finish(err));
    socket.once('close', () => finish(new Error('IPC connection closed before response arrived')));
    socket.once('connect', () => {
      socket.write(`${JSON.stringify(payload)}\n`);
    });
    socket.on('data', (chunk) => {
      buf += decoder.write(chunk);
      if (Buffer.byteLength(buf, 'utf8') > MAX_IPC_LINE_BYTES) {
        finish(new Error('IPC response exceeded max byte limit'));
        return;
      }
      const nl = buf.indexOf('\n');
      if (nl >= 0) {
        try {
          finish(null, JSON.parse(buf.slice(0, nl)));
        } catch (err) {
          finish(err);
        }
      }
    });
  });
}
