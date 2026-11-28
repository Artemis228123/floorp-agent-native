/**
 * Bidirectional Live Native Messaging <-> IPC Broker.
 * Hardened against reconnect correlation bugs, NaN bypasses, alias confusion, and cross-container leaks:
 *  - Uses randomUUID() per bridge call so host restarts can NEVER collide with old in-flight replies
 *  - Defaults to SAFE_DEFAULT_CAPABILITIES (least privilege); opt-in explicitly for prefs/addons/cookie mutations
 *  - Normalizes cookie destinations (`cookieStoreId` / `storeId`) BEFORE authorization and forwards ONLY normalized params
 *  - Enforces session `allowedAddonDirs` (intersection with browser pref allowlist) before forwarding `addons.install`
 *  - Enforces allowedContainerIds where targets resolve (tabId lookup + list/export/clear scoping)
 *  - Enforces policy & try/catch on browser-initiated sidebar agent.run frames
 */

import { randomUUID } from 'node:crypto';
import { existsSync, lstatSync, realpathSync } from 'node:fs';
import path from 'node:path';
import {
  createCapabilityPolicy,
  isPathWithinRoots,
  SAFE_DEFAULT_CAPABILITIES,
} from '../protocol/capabilities.mjs';
import {
  clampFiniteInt,
  createErrorResponse,
  createResponse,
  ERROR_CODES,
  MAX_NATIVE_MESSAGE_BYTES,
  METHODS,
  validateIncomingRequest,
} from '../protocol/schema.mjs';
import { EmbeddedAgentRunner } from './agent-runner.mjs';
import { attachNativeMessagingStreams, encodeNativeMessage } from './native-messaging.mjs';

const TAB_TARGETED_METHODS = new Set([
  METHODS.TABS_CLOSE,
  METHODS.TABS_NAVIGATE,
  METHODS.TABS_HANDOFF_HUMAN,
  METHODS.PAGE_READ,
  METHODS.PAGE_SNAPSHOT,
  METHODS.PAGE_PEEK_SNAPSHOT,
  METHODS.PAGE_DIFF,
  METHODS.PAGE_RAW_HTML,
  METHODS.PAGE_ACT,
  METHODS.HAR_EXPORT,
  METHODS.HAR_CLEAR,
]);

function checkSessionAddonRoots(filePath, temporary, sessionRoots) {
  if (!Array.isArray(sessionRoots) || sessionRoots.length === 0) return null;
  if (typeof filePath !== 'string' || filePath.trim() === '' || filePath.includes('\0')) {
    return 'Add-on filePath must be a non-empty local path without null bytes';
  }
  if (/^(?:\\\\|\/\/)/.test(filePath)) {
    return 'Add-on filePath must be a local filesystem path (UNC/network/device paths are forbidden)';
  }
  const segments = process.platform === 'win32' ? filePath.split(/[\\/]/) : filePath.split('/');
  if (segments.includes('..')) {
    return 'Add-on filePath must not contain parent-directory traversal ("..")';
  }
  if (!temporary && !/\.xpi$/i.test(filePath)) {
    return 'Permanent add-on installation requires a .xpi package path';
  }
  let canonicalTarget = path.resolve(filePath);
  if (existsSync(canonicalTarget)) {
    if (lstatSync(canonicalTarget).isSymbolicLink()) {
      return 'Add-on filePath must not be a symbolic link';
    }
    canonicalTarget = realpathSync(canonicalTarget);
  }
  const canonicalRoots = sessionRoots.map((r) => {
    const resolved = path.resolve(String(r));
    try {
      return existsSync(resolved) ? realpathSync(resolved) : resolved;
    } catch {
      return resolved;
    }
  });
  if (!isPathWithinRoots(canonicalTarget, canonicalRoots)) {
    return 'Add-on filePath is outside session-configured allowedAddonDirs';
  }
  return null;
}

export class LiveNativeMessagingBridge {
  #input;
  #output;
  #policy;
  #timeoutMs;
  #maxPending;
  #pending = new Map(); // uuid -> { resolve, reject, timer }
  #attached = null;
  #closed = false;
  #agentRunner;

  constructor(inputStream, outputStream, options = {}) {
    this.#input = inputStream;
    this.#output = outputStream;
    this.#policy = options.policy ?? createCapabilityPolicy(SAFE_DEFAULT_CAPABILITIES);
    this.#timeoutMs = clampFiniteInt(options.timeoutMs, 15_000, 200, 120_000, 'timeoutMs');
    this.#maxPending = clampFiniteInt(options.maxPending, 256, 4, 4096, 'maxPending');
    this.#agentRunner = new EmbeddedAgentRunner(
      (method, params) => this.invoke(method, params),
      { maxHistory: options.maxAgentHistory ?? 100, planner: options.planner },
    );

    this.#attached = attachNativeMessagingStreams(
      this.#input,
      this.#output,
      (frame) => this.#onBrowserFrame(frame),
      {
        maxBytes: options.maxBytes ?? MAX_NATIVE_MESSAGE_BYTES,
        onError: (err) => {
          options.onError?.(err);
          if (err?.fatalFraming) this.close('Fatal Native Messaging framing error');
        },
      },
    );

    const onDisconnect = () => this.close('Native Messaging stream closed');
    this.#input.once('end', onDisconnect);
    this.#input.once('close', onDisconnect);
  }

  get pendingCount() {
    return this.#pending.size;
  }

  get isClosed() {
    return this.#closed;
  }

  async #sendRawToBrowser(method, params) {
    if (this.#closed) {
      const err = new Error('Native Messaging bridge to browser is disconnected');
      err.rpcCode = ERROR_CODES.BRIDGE_DISCONNECTED;
      throw err;
    }
    if (this.#pending.size >= this.#maxPending) {
      const err = new Error(`Bridge pending request cap (${this.#maxPending}) reached`);
      err.rpcCode = ERROR_CODES.MEMORY_LIMIT_EXCEEDED;
      throw err;
    }
    const bridgeId = `b-${randomUUID()}`;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.#pending.delete(bridgeId);
        const err = new Error(`Browser Native Messaging call "${method}" timed out after ${this.#timeoutMs}ms`);
        err.rpcCode = ERROR_CODES.BRIDGE_TIMEOUT;
        reject(err);
      }, this.#timeoutMs);
      this.#pending.set(bridgeId, { resolve, reject, timer });
      try {
        this.#output.write(encodeNativeMessage({
          jsonrpc: '2.0',
          id: bridgeId,
          method,
          params,
        }));
      } catch (writeErr) {
        clearTimeout(timer);
        this.#pending.delete(bridgeId);
        reject(writeErr);
      }
    });
  }

  async #onBrowserFrame(frame) {
    if (frame && frame.id !== undefined && ('result' in frame || 'error' in frame)) {
      const waiter = this.#pending.get(frame.id);
      if (waiter) {
        clearTimeout(waiter.timer);
        this.#pending.delete(frame.id);
        waiter.resolve(frame);
      }
      return undefined;
    }

    if (frame && typeof frame.method === 'string') {
      const id = frame.id ?? null;
      const perm = this.#policy.canInvoke(frame.method, frame.params ?? {});
      if (!perm.allowed) {
        return createErrorResponse(id, perm.code ?? ERROR_CODES.PERMISSION_DENIED, perm.reason);
      }
      try {
        if (frame.method === METHODS.AGENT_RUN) {
          return createResponse(id, await this.#agentRunner.runTask(frame.params ?? {}));
        }
        if (frame.method === METHODS.AGENT_STATUS) {
          return createResponse(id, this.#agentRunner.getStatus(frame.params?.runId));
        }
        if (frame.method === METHODS.AGENT_CANCEL) {
          return createResponse(id, this.#agentRunner.cancel(frame.params?.runId));
        }
        return createErrorResponse(id, ERROR_CODES.METHOD_NOT_FOUND, `Unsupported browser-initiated method: ${frame.method}`);
      } catch (err) {
        return createErrorResponse(id, ERROR_CODES.INTERNAL_ERROR, err instanceof Error ? err.message : String(err));
      }
    }
    return undefined;
  }

  async handleJsonRpc(rawMsg) {
    const check = validateIncomingRequest(rawMsg);
    if (!check.ok) {
      return createErrorResponse(rawMsg?.id ?? null, check.code, check.message);
    }
    const perm = this.#policy.canInvoke(check.method, check.params);
    if (!perm.allowed) {
      return createErrorResponse(check.id, perm.code ?? ERROR_CODES.PERMISSION_DENIED, perm.reason);
    }
    const normalizedParams = perm.normalizedParams ?? check.params;

    if (check.method === METHODS.ADDONS_INSTALL) {
      const sessionErr = checkSessionAddonRoots(
        normalizedParams.filePath,
        Boolean(normalizedParams.temporary),
        this.#policy.getAllowedAddonDirs(),
      );
      if (sessionErr) {
        return createErrorResponse(check.id, ERROR_CODES.PERMISSION_DENIED, sessionErr);
      }
    }

    if (check.method === METHODS.AGENT_RUN) {
      try {
        return createResponse(check.id, await this.#agentRunner.runTask(normalizedParams));
      } catch (err) {
        return createErrorResponse(check.id, ERROR_CODES.INTERNAL_ERROR, err instanceof Error ? err.message : String(err));
      }
    }
    if (check.method === METHODS.AGENT_STATUS) {
      return createResponse(check.id, this.#agentRunner.getStatus(normalizedParams.runId));
    }
    if (check.method === METHODS.AGENT_CANCEL) {
      return createResponse(check.id, this.#agentRunner.cancel(normalizedParams.runId));
    }

    try {
      // Enforce container scope where tabId targets resolve!
      const allowedContainers = this.#policy.getAllowedContainerIds();
      if (allowedContainers && TAB_TARGETED_METHODS.has(check.method) && normalizedParams.tabId !== undefined) {
        const tabsReply = await this.#sendRawToBrowser(METHODS.TABS_LIST, {});
        if (tabsReply?.error || !Array.isArray(tabsReply?.result)) {
          return createErrorResponse(check.id, ERROR_CODES.PERMISSION_DENIED, 'Unable to verify tab container scope');
        }
        const targetTab = tabsReply.result.find(t => t.tabId === Number(normalizedParams.tabId));
        if (targetTab && !this.#policy.isContainerAllowed(targetTab.cookieStoreId)) {
          return createErrorResponse(check.id, ERROR_CODES.PERMISSION_DENIED, `Tab ${targetTab.tabId} belongs to container "${targetTab.cookieStoreId}" outside session scope`);
        }
      }

      const forwardParams = allowedContainers && (check.method === METHODS.HAR_EXPORT || check.method === METHODS.HAR_CLEAR)
        ? { ...normalizedParams, allowedContainerIds: allowedContainers }
        : normalizedParams;

      const browserReply = await this.#sendRawToBrowser(check.method, forwardParams);
      if (browserReply.error) {
        return createErrorResponse(check.id, browserReply.error.code ?? ERROR_CODES.INTERNAL_ERROR, browserReply.error.message, browserReply.error.data);
      }

      // Constrain unfiltered list/export results to granted container stores
      let finalResult = browserReply.result;
      if (allowedContainers) {
        const allowedSet = new Set(allowedContainers);
        if (check.method === METHODS.TABS_LIST && Array.isArray(finalResult)) {
          finalResult = finalResult.filter(t => allowedSet.has(t.cookieStoreId));
        } else if (check.method === METHODS.CONTAINERS_LIST && Array.isArray(finalResult)) {
          finalResult = finalResult.filter(c => allowedSet.has(c.cookieStoreId));
        } else if ((check.method === METHODS.COOKIES_LIST || check.method === METHODS.COOKIES_EXPORT_JAR) && Array.isArray(finalResult)) {
          finalResult = finalResult.filter(c => allowedSet.has(c.cookieStoreId ?? c.storeId ?? 'firefox-default'));
        } else if (check.method === METHODS.HAR_EXPORT && Array.isArray(finalResult?.log?.entries)) {
          finalResult = {
            ...finalResult,
            log: { ...finalResult.log, entries: finalResult.log.entries.filter(e => allowedSet.has(e._cookieStoreId ?? 'firefox-default')) },
          };
        }
      }
      return createResponse(check.id, finalResult);
    } catch (err) {
      const code = typeof err?.rpcCode === 'number' ? err.rpcCode : ERROR_CODES.BRIDGE_DISCONNECTED;
      return createErrorResponse(check.id, code, err instanceof Error ? err.message : String(err));
    }
  }

  async invoke(method, params = {}) {
    const reply = await this.handleJsonRpc({ jsonrpc: '2.0', id: `inv-${randomUUID()}`, method, params });
    if (reply.error) {
      const err = new Error(reply.error.message);
      err.rpcCode = reply.error.code;
      err.rpcData = reply.error.data;
      throw err;
    }
    return reply.result;
  }

  close(reason = 'Bridge closed') {
    if (this.#closed) return;
    this.#closed = true;
    this.#attached?.detach();
    this.#attached = null;
    for (const [, waiter] of this.#pending.entries()) {
      clearTimeout(waiter.timer);
      const err = new Error(reason);
      err.rpcCode = ERROR_CODES.BRIDGE_DISCONNECTED;
      waiter.reject(err);
    }
    this.#pending.clear();
  }
}
