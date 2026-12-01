/**
 * Hardened Local Warm IPC Daemon (Windows Named Pipe / Owner-Private Unix Domain Socket).
 * Security & Bounded-Memory Invariants:
 *  - On Unix, verifies dedicated owner-private directory (`0o700`, owned by current UID, not symlink);
 *    NEVER chmods a pre-existing shared directory and fails startup on unsafe permissions
 *  - Enforces `chmod 0o600` on the Unix socket (fails startup if securing fails)
 *  - Serializes stale-socket cleanup + bind with an exclusive lock file, and ONLY unlinks an existing
 *    socket on unambiguous `ECONNREFUSED` (never on timeout, EACCES, or live connections)
 *  - Optional per-session `authToken` verified via UTF-8 byte-length `timingSafeEqual`
 *  - Caps max concurrent clients (default 64) + idle socket timeout + per-line MAX_IPC_LINE_BYTES
 *  - True writable backpressure: pauses reads and awaits `drain` before dispatching the next queued RPC
 *  - `sendIpcRequest` rejects promptly on premature close/end and enforces MAX_IPC_LINE_BYTES
 */

import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  readlinkSync,
  rmSync,
} from 'node:fs';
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

export function validateAuthToken(raw, label = 'authToken') {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== 'string') {
    throw new Error(`${label} must be a string`);
  }
  if (raw.length === 0 || !raw.trim() || raw !== raw.trim() || /[\r\n\0]/.test(raw)) {
    throw new Error(`${label} must be a non-empty token without leading/trailing whitespace or control characters`);
  }
  return raw;
}

function hmacProof(secret, label, clientNonce, serverNonce) {
  return createHmac('sha256', secret)
    .update(`${label}:${clientNonce}:${serverNonce}`, 'utf8')
    .digest('hex');
}

/**
 * Validate EVERY ancestor component in exact POSIX left-to-right kernel lookup order,
 * expanding root-owned symlinks in-place BEFORE applying any subsequent `..` component
 * so neither `..` collapsing nor nested symlink indirection can bypass validation.
 */
export function verifySafeAncestorChain(dir, deps = {}) {
  const fsLstat = deps.lstatSync ?? lstatSync;
  const fsReadlink = deps.readlinkSync ?? readlinkSync;
  const pathApi = deps.pathApi ?? path;
  const uid = deps.uid !== undefined
    ? deps.uid
    : (typeof process.getuid === 'function' ? process.getuid() : null);

  const checkDirStat = (p, st) => {
    if (!st.isDirectory()) {
      throw new Error(`IPC ancestor is not a directory: ${p}`);
    }
    if (uid !== null && st.uid !== 0 && st.uid !== uid) {
      throw new Error(`IPC ancestor directory is owned by another untrusted UID (${st.uid}): ${p}`);
    }
    // Reject ANY group-writable (0o020) OR world-writable (0o002) ancestor unless sticky bit (0o1000) protects entries!
    const sticky = (st.mode & 0o1000) !== 0;
    const groupOrWorldWritable = (st.mode & 0o022) !== 0;
    if (groupOrWorldWritable && !sticky) {
      throw new Error(`IPC ancestor directory is group/world-writable without sticky bit (${(st.mode & 0o7777).toString(8)}): ${p}`);
    }
  };

  // Preserve raw parent segments (do NOT collapse `..` before traversing preceding components!)
  const rawParent = pathApi.dirname(dir);
  const absRawParent = pathApi.isAbsolute(rawParent)
    ? rawParent
    : `${deps.cwd ?? process.cwd()}/${rawParent}`;

  let current = '/';
  const rootStat = fsLstat(current);
  checkDirStat(current, rootStat);

  const segments = absRawParent.split('/').filter(Boolean);
  let symlinkHops = 0;

  while (segments.length > 0) {
    const seg = segments.shift();
    if (!seg || seg === '.') continue;
    if (seg === '..') {
      current = pathApi.dirname(current);
      continue;
    }

    const nextPath = current === '/' ? `/${seg}` : `${current}/${seg}`;
    let st;
    try {
      st = fsLstat(nextPath);
    } catch (err) {
      if (err?.code === 'ENOENT') {
        // Non-existent intermediate component; stop descending since existing ancestors are validated
        break;
      }
      throw err;
    }

    if (st.isSymbolicLink()) {
      if (uid !== null && st.uid !== 0) {
        throw new Error(`IPC ancestor path is an untrusted symlink: ${nextPath}`);
      }
      if (++symlinkHops > 32) {
        throw new Error(`Excessive symlink indirection in IPC ancestor chain: ${nextPath}`);
      }
      const linkRaw = String(fsReadlink(nextPath));
      const targetSegs = linkRaw.split('/').filter(Boolean);
      if (linkRaw.startsWith('/')) {
        current = '/';
      }
      // Expand raw symlink target components in-place BEFORE any remaining segments (including `..`)!
      segments.unshift(...targetSegs);
      continue;
    }

    checkDirStat(nextPath, st);
    current = nextPath;
  }
}

function ensureOwnerPrivateDir(dir, allowCreateFinal) {
  verifySafeAncestorChain(dir);

  // Create only the final directory with mode 0o700; NEVER chmod by pathname on existing directories!
  if (allowCreateFinal) {
    try {
      mkdirSync(dir, { mode: 0o700 });
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err;
    }
  }

  const stat = lstatSync(dir);
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new Error(`IPC socket parent must be a real directory (not symlink): ${dir}`);
  }
  if (typeof process.getuid === 'function' && stat.uid !== process.getuid()) {
    throw new Error(`IPC socket parent directory is owned by another UID: ${dir}`);
  }
  if ((stat.mode & 0o777) !== 0o700) {
    throw new Error(`IPC socket parent directory must have exact mode 0700 (got ${(stat.mode & 0o777).toString(8)}): ${dir}`);
  }
}

export function defaultUnixRuntimeDir() {
  const xdg = process.env.XDG_RUNTIME_DIR;
  let base;
  if (xdg && xdg.trim()) {
    base = path.join(xdg, 'floorp-agent-native');
  } else {
    const stateParent = path.join(os.homedir(), '.local', 'state');
    if (!existsSync(stateParent)) {
      mkdirSync(stateParent, { recursive: true, mode: 0o700 });
    }
    base = path.join(stateParent, 'floorp-agent-native');
  }
  ensureOwnerPrivateDir(base, true);
  return base;
}

export function defaultIpcEndpoint(sessionId = 'default') {
  const safe = String(sessionId).replace(/[^a-zA-Z0-9_-]/g, '-').slice(0, 48) || 'default';
  if (process.platform === 'win32') {
    return `\\\\.\\pipe\\floorp-agent-native-${safe}`;
  }
  return path.join(defaultUnixRuntimeDir(), `${safe}.sock`);
}

/**
 * Probe an existing Unix socket strictly:
 *  - 'live'      -> connection succeeded (active daemon; MUST refuse to replace)
 *  - 'stale'     -> unambiguous ECONNREFUSED / ENOENT (safe to unlink while holding bind lock)
 *  - 'ambiguous' -> timeout, EACCES, EPERM, or other error (MUST preserve existing endpoint and fail!)
 */
function probeUnixSocketStatus(socketPath, timeoutMs = 400) {
  return new Promise((resolve) => {
    const probe = net.createConnection(socketPath);
    let settled = false;
    const done = (status) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      probe.destroy();
      resolve(status);
    };
    const timer = setTimeout(() => done('ambiguous'), timeoutMs);
    probe.once('connect', () => done('live'));
    probe.once('error', (err) => {
      if (err?.code === 'ECONNREFUSED' || err?.code === 'ENOENT') {
        done('stale');
      } else {
        done('ambiguous');
      }
    });
  });
}

export function probeEndpointOccupied(endpoint, timeoutMs = 400) {
  return new Promise((resolve) => {
    const probe = net.createConnection(endpoint);
    let settled = false;
    const done = (occupied) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      probe.destroy();
      resolve(occupied);
    };
    const timer = setTimeout(() => done(true), timeoutMs);
    probe.once('connect', () => done(true));
    probe.once('error', (err) => {
      // Only unambiguous ENOENT / ECONNREFUSED confirms the endpoint is unoccupied; fail closed otherwise
      if (err?.code === 'ENOENT' || err?.code === 'ECONNREFUSED') {
        done(false);
      } else {
        done(true);
      }
    });
  });
}

export async function startIpcDaemon(runtime, options = {}) {
  const isCustomEndpoint = Boolean(options.endpoint);
  const endpoint = options.endpoint ?? defaultIpcEndpoint(options.sessionId);
  const maxClients = clampFiniteInt(options.maxClients, 64, 1, 512, 'maxClients');
  const idleTimeoutMs = clampFiniteInt(options.idleTimeoutMs, 60_000, 1000, 600_000, 'idleTimeoutMs');
  const authToken = options.authToken !== undefined && options.authToken !== ''
    ? validateAuthToken(options.authToken, 'authToken')
    : null;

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
    let waitingDrain = false;
    let closed = false;
    let handshakeState = null; // { clientNonce, serverNonce }
    let socketAuthed = false;

    const maybeResume = () => {
      if (!closed && !socket.destroyed && !waitingDrain && queue.length < 16) {
        socket.resume();
      }
    };

    const writeReplyWithBackpressure = (obj) => {
      if (closed || socket.destroyed) return Promise.resolve();
      const ok = socket.write(`${JSON.stringify(obj)}\n`);
      if (ok) return Promise.resolve();
      waitingDrain = true;
      socket.pause();
      return new Promise((resolve) => {
        const finish = () => {
          waitingDrain = false;
          socket.off('drain', finish);
          socket.off('close', finish);
          socket.off('error', finish);
          maybeResume();
          resolve();
        };
        socket.once('drain', finish);
        socket.once('close', finish);
        socket.once('error', finish);
      });
    };

    const drainQueue = async () => {
      if (processing) return;
      processing = true;
      try {
        while (queue.length > 0 && !closed && !socket.destroyed) {
          const line = queue.shift();
          try {
            const msg = JSON.parse(line);
            if (msg && msg.__ipc_handshake === true) {
              const clientNonce = typeof msg.clientNonce === 'string' && /^[a-f0-9]{16,64}$/i.test(msg.clientNonce)
                ? msg.clientNonce
                : null;
              if (!clientNonce) {
                await writeReplyWithBackpressure({ __ipc_handshake_reply: false, error: 'Invalid clientNonce' });
                continue;
              }
              if (!authToken) {
                await writeReplyWithBackpressure({ __ipc_handshake_reply: true, authRequired: false });
                continue;
              }
              const serverNonce = randomBytes(16).toString('hex');
              handshakeState = { clientNonce, serverNonce };
              const serverProof = hmacProof(authToken, 'server', clientNonce, serverNonce);
              await writeReplyWithBackpressure({ __ipc_handshake_reply: true, authRequired: true, serverNonce, serverProof });
              continue;
            }
            if (authToken) {
              let authorized = socketAuthed;
              if (!authorized && handshakeState && typeof msg?.__ipc_client_proof === 'string') {
                const expectedClient = hmacProof(authToken, 'client', handshakeState.clientNonce, handshakeState.serverNonce);
                if (safeTokenEquals(expectedClient, msg.__ipc_client_proof)) {
                  authorized = true;
                  socketAuthed = true;
                  handshakeState = null;
                }
              }
              if (!authorized) {
                await writeReplyWithBackpressure(createErrorResponse(msg?.id ?? null, ERROR_CODES.AUTH_REQUIRED, 'Missing or invalid IPC mutual HMAC authentication'));
                continue;
              }
            }
            const reply = await runtime.handleJsonRpc(msg);
            await writeReplyWithBackpressure(reply);
          } catch (err) {
            await writeReplyWithBackpressure(createErrorResponse(null, ERROR_CODES.PARSE_ERROR, err instanceof Error ? err.message : 'Invalid JSON'));
          }
        }
      } finally {
        processing = false;
        maybeResume();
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
          socket.write(`${JSON.stringify(createErrorResponse(null, ERROR_CODES.MESSAGE_TOO_LARGE, 'IPC line exceeds max byte limit'))}\n`);
          socket.destroy();
          return;
        }
        queue.push(line);
        if (queue.length >= 16) socket.pause();
      }
      if (Buffer.byteLength(pendingText, 'utf8') > MAX_IPC_LINE_BYTES) {
        socket.write(`${JSON.stringify(createErrorResponse(null, ERROR_CODES.MESSAGE_TOO_LARGE, 'IPC line exceeds max byte limit'))}\n`);
        pendingText = '';
        socket.destroy();
        return;
      }
      void drainQueue();
    };

    const cleanup = () => {
      closed = true;
      waitingDrain = false;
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

  if (process.platform !== 'win32') {
    const dir = path.dirname(endpoint);
    // Create final dir with 0o700 (handling EEXIST safely without pathname chmod) and strictly verify owner + 0o700
    ensureOwnerPrivateDir(dir, true);

    // Serialize stale-socket probe/unlink + listen using an exclusive lock file inside the owner-private dir
    const lockPath = `${endpoint}.bindlock`;
    let lockFd = null;
    try {
      lockFd = openSync(lockPath, 'wx', 0o600);
    } catch (lockErr) {
      const err = new Error(`Concurrent IPC daemon bind already in progress for ${endpoint}: ${lockErr.message}`);
      err.code = 'EADDRINUSE';
      throw err;
    }

    try {
      if (existsSync(endpoint)) {
        const stat = lstatSync(endpoint);
        if (!stat.isSocket()) {
          throw new Error(`Refusing to remove non-socket path at IPC endpoint: ${endpoint}`);
        }
        if (typeof process.getuid === 'function' && stat.uid !== process.getuid()) {
          throw new Error(`Refusing to touch IPC socket owned by another UID: ${endpoint}`);
        }
        const status = await probeUnixSocketStatus(endpoint);
        if (status !== 'stale') {
          const err = new Error(
            status === 'live'
              ? `IPC endpoint is already occupied by a live daemon: ${endpoint}`
              : `Refusing to unlink IPC socket with ambiguous probe status: ${endpoint}`,
          );
          err.code = 'EADDRINUSE';
          throw err;
        }
        rmSync(endpoint, { force: true });
      }

      await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(endpoint, () => {
          server.off('error', reject);
          resolve();
        });
      });

      // Strictly secure Unix socket permissions — fail startup if chmod or verification fails
      try {
        chmodSync(endpoint, 0o600);
        const sockStat = lstatSync(endpoint);
        if ((sockStat.mode & 0o077) !== 0) {
          throw new Error(`Socket permissions remained unsafe (${(sockStat.mode & 0o777).toString(8)})`);
        }
      } catch (secErr) {
        await new Promise((r) => server.close(() => r()));
        try { rmSync(endpoint, { force: true }); } catch {}
        throw new Error(`Failed to enforce 0600 permissions on IPC socket ${endpoint}: ${secErr.message}`);
      }
    } finally {
      if (lockFd !== null) {
        try { closeSync(lockFd); } catch {}
      }
      try { rmSync(lockPath, { force: true }); } catch {}
    }
  } else {
    // Windows Named Pipes permit multiple server instances on the same name unless probed first!
    if (await probeEndpointOccupied(endpoint, 300)) {
      const err = new Error(`IPC Named Pipe endpoint is already occupied: ${endpoint}`);
      err.code = 'EADDRINUSE';
      throw err;
    }
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(endpoint, () => {
        server.off('error', reject);
        resolve();
      });
    });
  }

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
  const rawToken = typeof options === 'object' ? options.authToken : undefined;
  const authToken = rawToken !== undefined && rawToken !== '' ? validateAuthToken(rawToken, 'authToken') : undefined;
  // ALWAYS strip any caller-supplied top-level authToken from the outgoing request on BOTH authenticated and unauthenticated paths!
  const { authToken: _strippedAuthToken, ...cleanRequest } = (request && typeof request === 'object' ? request : {});

  return new Promise((resolve, reject) => {
    const socket = net.createConnection(endpoint);
    const decoder = new StringDecoder('utf8');
    let buf = '';
    let settled = false;
    let phase = authToken ? 'await_handshake' : 'await_rpc';
    const clientNonce = authToken ? randomBytes(16).toString('hex') : null;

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
      if (authToken) {
        // Mutual challenge-response: authenticate the peer BEFORE sending any credential or RPC payload!
        socket.write(`${JSON.stringify({ __ipc_handshake: true, clientNonce })}\n`);
      } else {
        socket.write(`${JSON.stringify(cleanRequest)}\n`);
      }
    });
    socket.on('data', (chunk) => {
      buf += decoder.write(chunk);
      if (Buffer.byteLength(buf, 'utf8') > MAX_IPC_LINE_BYTES) {
        finish(new Error('IPC response exceeded max byte limit'));
        return;
      }
      let nl;
      while ((nl = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, nl);
        buf = buf.slice(nl + 1);
        let parsed;
        try {
          parsed = JSON.parse(line);
        } catch (err) {
          finish(err);
          return;
        }
        if (phase === 'await_handshake') {
          if (
            !parsed
            || parsed.__ipc_handshake_reply !== true
            || parsed.authRequired !== true
            || typeof parsed.serverNonce !== 'string'
            || !/^[a-f0-9]{16,64}$/i.test(parsed.serverNonce)
            || typeof parsed.serverProof !== 'string'
          ) {
            finish(new Error('IPC server failed mutual authentication handshake (unauthenticated or mismatched peer)'));
            return;
          }
          const expectedServerProof = hmacProof(authToken, 'server', clientNonce, parsed.serverNonce);
          if (!safeTokenEquals(expectedServerProof, parsed.serverProof)) {
            finish(new Error('IPC server failed mutual authentication handshake (invalid server proof)'));
            return;
          }
          const clientProof = hmacProof(authToken, 'client', clientNonce, parsed.serverNonce);
          phase = 'await_rpc';
          socket.write(`${JSON.stringify({ ...cleanRequest, __ipc_client_proof: clientProof })}\n`);
          continue;
        }
        finish(null, parsed);
        return;
      }
    });
  });
}
