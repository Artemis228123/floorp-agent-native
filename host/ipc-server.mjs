/**
 * Local Warm IPC Daemon (Windows Named Pipe / Unix Domain Socket).
 * Avoids cold-booting browser processes per agent tool call (like vercel/agent-browser's daemon),
 * while speaking native Gecko JSON-RPC without any DevTools/CDP port.
 *
 * Strict Zero-Leak Hygiene:
 *  - Every client socket is tracked in a Set and removed on close/error
 *  - Per-socket NDJSON line buffer has a hard MAX_IPC_LINE_BYTES ceiling
 *  - Shutdown destroys all open sockets and unlinks Unix socket paths cleanly
 */

import { rmSync } from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { createErrorResponse, ERROR_CODES, MAX_IPC_LINE_BYTES } from '../protocol/schema.mjs';

export function defaultIpcEndpoint(sessionId = 'default') {
  const safe = String(sessionId).replace(/[^a-zA-Z0-9_-]/g, '-').slice(0, 48) || 'default';
  if (process.platform === 'win32') {
    return `\\\\.\\pipe\\floorp-agent-native-${safe}`;
  }
  return path.join(os.tmpdir(), `floorp-agent-native-${safe}.sock`);
}

export async function startIpcDaemon(runtime, options = {}) {
  const endpoint = options.endpoint ?? defaultIpcEndpoint(options.sessionId);
  if (process.platform !== 'win32') {
    try { rmSync(endpoint, { force: true }); } catch {}
  }

  const sockets = new Set();
  const server = net.createServer((socket) => {
    sockets.add(socket);
    let buf = '';

    const onData = async (chunk) => {
      buf += chunk.toString('utf8');
      if (Buffer.byteLength(buf, 'utf8') > MAX_IPC_LINE_BYTES) {
        socket.write(`${JSON.stringify(createErrorResponse(null, ERROR_CODES.MESSAGE_TOO_LARGE, 'IPC line exceeds max byte limit'))}\n`);
        buf = '';
        socket.destroy();
        return;
      }
      let nl;
      while ((nl = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        try {
          const msg = JSON.parse(line);
          const reply = await runtime.handleJsonRpc(msg);
          if (!socket.destroyed) socket.write(`${JSON.stringify(reply)}\n`);
        } catch (err) {
          if (!socket.destroyed) {
            socket.write(`${JSON.stringify(createErrorResponse(null, ERROR_CODES.PARSE_ERROR, err instanceof Error ? err.message : 'Invalid JSON'))}\n`);
          }
        }
      }
    };

    const cleanup = () => {
      socket.off('data', onData);
      buf = '';
      sockets.delete(socket);
    };

    socket.on('data', onData);
    socket.once('close', cleanup);
    socket.once('error', cleanup);
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(endpoint, () => {
      server.off('error', reject);
      resolve();
    });
  });

  return {
    endpoint,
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

export async function sendIpcRequest(endpoint, request, timeoutMs = 10_000) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection(endpoint);
    let buf = '';
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error(`IPC request timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    const finish = (err, val) => {
      clearTimeout(timer);
      socket.destroy();
      if (err) reject(err);
      else resolve(val);
    };

    socket.once('error', (err) => finish(err));
    socket.once('connect', () => {
      socket.write(`${JSON.stringify(request)}\n`);
    });
    socket.on('data', (chunk) => {
      buf += chunk.toString('utf8');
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
