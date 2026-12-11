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
import { existsSync, lstatSync, realpathSync, statSync } from 'node:fs';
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
  MAX_UPLOAD_FILE_BYTES,
  MAX_UPLOAD_FILES,
  MAX_UPLOAD_TOTAL_BYTES,
  METHODS,
  validateIncomingRequest,
} from '../protocol/schema.mjs';
import { ROUTINE_METHODS, RoutineEngine } from '../routines/index.mjs';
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
  METHODS.PAGE_SCREENSHOT,
  METHODS.PAGE_ACT,
  METHODS.PAGE_UPLOAD,
  METHODS.PAGE_WAIT_FOR,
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

function checkSessionUploadFiles(files, sessionRoots) {
  if (!Array.isArray(sessionRoots) || sessionRoots.length === 0) {
    return 'File upload blocked: configure --allow-upload-dir (allowedUploadDirs) before using page.upload';
  }
  if (!Array.isArray(files) || files.length === 0) {
    return 'page.upload requires a non-empty array of local file paths';
  }
  if (files.length > MAX_UPLOAD_FILES) {
    return `page.upload supports at most ${MAX_UPLOAD_FILES} files per call`;
  }
  const canonicalRoots = sessionRoots.map((r) => {
    const resolved = path.resolve(String(r));
    try {
      return existsSync(resolved) ? realpathSync(resolved) : resolved;
    } catch {
      return resolved;
    }
  });
  let totalBytes = 0;
  for (const filePath of files) {
    if (typeof filePath !== 'string' || filePath.trim() === '' || filePath.includes('\0')) {
      return 'Upload filePath must be a non-empty local path without null bytes';
    }
    if (/^(?:\\\\|\/\/)/.test(filePath)) {
      return 'Upload filePath must be a local filesystem path (UNC/network/device paths are forbidden)';
    }
    const isAbs = process.platform === 'win32' ? /^[A-Za-z]:[\\/]/.test(filePath) : filePath.startsWith('/');
    if (!isAbs) {
      return 'Upload filePath must be an absolute local path';
    }
    const segments = process.platform === 'win32' ? filePath.split(/[\\/]/) : filePath.split('/');
    if (segments.includes('..')) {
      return 'Upload filePath must not contain parent-directory traversal ("..")';
    }
    const resolved = path.resolve(filePath);
    if (!existsSync(resolved)) {
      return `Upload filePath does not exist: ${filePath}`;
    }
    if (lstatSync(resolved).isSymbolicLink()) {
      return 'Upload filePath must not be a symbolic link';
    }
    const canonicalTarget = realpathSync(resolved);
    if (!isPathWithinRoots(canonicalTarget, canonicalRoots)) {
      return 'Upload filePath is outside session-configured allowedUploadDirs';
    }
    const st = statSync(canonicalTarget);
    if (!st.isFile()) {
      return 'Upload filePath must reference a regular file';
    }
    if (st.size > MAX_UPLOAD_FILE_BYTES) {
      return `Upload file "${path.basename(canonicalTarget)}" (${st.size}B) exceeds max file size (${MAX_UPLOAD_FILE_BYTES}B)`;
    }
    totalBytes += st.size;
    if (totalBytes > MAX_UPLOAD_TOTAL_BYTES) {
      return `Total upload size (${totalBytes}B) exceeds ceiling (${MAX_UPLOAD_TOTAL_BYTES}B)`;
    }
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
  #tabSnapshots = new Map(); // Bounded per-tab snapshot cache (max 64) for semantic trace anchoring
  #tabContainers = new Map(); // Bounded per-tab cookieStoreId cache (max 128) for trace container tagging
  #attached = null;
  #closed = false;
  #agentRunner;
  #routineEngine;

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
    this.#routineEngine = new RoutineEngine(
      (method, params) => this.invoke(method, params),
      {
        routinesFile: options.routinesFile,
        healer: options.healer,
        maxRoutines: options.maxRoutines,
      },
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

  async #sendRawToBrowser(method, params, timeoutOverrideMs = null) {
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
    const effectiveTimeoutMs = typeof timeoutOverrideMs === 'number' && Number.isFinite(timeoutOverrideMs)
      ? Math.max(this.#timeoutMs, Math.trunc(timeoutOverrideMs))
      : this.#timeoutMs;
    const bridgeId = `b-${randomUUID()}`;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.#pending.delete(bridgeId);
        const err = new Error(`Browser Native Messaging call "${method}" timed out after ${effectiveTimeoutMs}ms`);
        err.rpcCode = ERROR_CODES.BRIDGE_TIMEOUT;
        reject(err);
      }, effectiveTimeoutMs);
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
        if (ROUTINE_METHODS.has(frame.method)) {
          return createResponse(id, await this.#routineEngine.invoke(frame.method, frame.params ?? {}, this.#policy.getAllowedContainerIds()));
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

    if (check.method === METHODS.PAGE_UPLOAD) {
      const uploadErr = checkSessionUploadFiles(
        normalizedParams.files,
        this.#policy.getAllowedUploadDirs(),
      );
      if (uploadErr) {
        return createErrorResponse(check.id, ERROR_CODES.PERMISSION_DENIED, uploadErr);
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
    if (ROUTINE_METHODS.has(check.method)) {
      try {
        const res = await this.#routineEngine.invoke(check.method, normalizedParams, this.#policy.getAllowedContainerIds());
        return createResponse(check.id, res);
      } catch (err) {
        const code = typeof err?.rpcCode === 'number' ? err.rpcCode : ERROR_CODES.INTERNAL_ERROR;
        return createErrorResponse(check.id, code, err instanceof Error ? err.message : String(err), err?.rpcData);
      }
    }

    try {
      // Enforce container scope where tabId targets resolve, and capture verified container directly!
      const allowedContainers = this.#policy.getAllowedContainerIds();
      let verifiedCookieStoreId = null;
      if (allowedContainers && TAB_TARGETED_METHODS.has(check.method) && normalizedParams.tabId !== undefined) {
        const tabsReply = await this.#sendRawToBrowser(METHODS.TABS_LIST, {});
        if (tabsReply?.error || !Array.isArray(tabsReply?.result)) {
          return createErrorResponse(check.id, ERROR_CODES.PERMISSION_DENIED, 'Unable to verify tab container scope');
        }
        for (const t of tabsReply.result.slice(0, 128)) {
          this.#rememberTabContainer(Number(t.tabId), t.cookieStoreId);
        }
        const targetTab = tabsReply.result.find(t => t.tabId === Number(normalizedParams.tabId));
        if (!targetTab) {
          return createErrorResponse(check.id, ERROR_CODES.PERMISSION_DENIED, `Tab ${normalizedParams.tabId} not found in verifiable tab list`);
        }
        this.#rememberTabContainer(Number(targetTab.tabId), targetTab.cookieStoreId);
        verifiedCookieStoreId = targetTab.cookieStoreId;
        if (!this.#policy.isContainerAllowed(targetTab.cookieStoreId)) {
          return createErrorResponse(check.id, ERROR_CODES.PERMISSION_DENIED, `Tab ${targetTab.tabId} belongs to container "${targetTab.cookieStoreId}" outside session scope`);
        }
      }

      const forwardParams = allowedContainers && (check.method === METHODS.HAR_EXPORT || check.method === METHODS.HAR_CLEAR)
        ? { ...normalizedParams, allowedContainerIds: allowedContainers }
        : normalizedParams;

      let timeoutOverrideMs = null;
      if (
        check.method === METHODS.PAGE_WAIT_FOR
        || check.method === METHODS.TABS_NAVIGATE
        || check.method === METHODS.TABS_OPEN
        || check.method === METHODS.TABS_OPEN_BG_WINDOW
      ) {
        const defaultWait = check.method === METHODS.PAGE_WAIT_FOR ? 5000 : 15_000;
        const waitMs = clampFiniteInt(forwardParams.timeoutMs, defaultWait, 50, 30_000, 'timeoutMs');
        timeoutOverrideMs = Math.max(this.#timeoutMs, waitMs + 5000);
      } else if (check.method === METHODS.PAGE_SCREENSHOT || check.method === METHODS.PAGE_UPLOAD) {
        timeoutOverrideMs = Math.max(this.#timeoutMs, 25_000);
      }

      const browserReply = await this.#sendRawToBrowser(check.method, forwardParams, timeoutOverrideMs);
      if (browserReply.error) {
        return createErrorResponse(check.id, browserReply.error.code ?? ERROR_CODES.INTERNAL_ERROR, browserReply.error.message, browserReply.error.data);
      }

      // Observe live browser actions/snapshots into RoutineEngine using verified container ONLY (never guess default!)
      this.#observeLiveResult(check.method, normalizedParams, browserReply.result, verifiedCookieStoreId);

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

  #rememberTabContainer(tabId, cookieStoreId) {
    if (!Number.isInteger(tabId) || !cookieStoreId) return;
    if (this.#tabContainers.has(tabId)) {
      this.#tabContainers.delete(tabId);
    } else if (this.#tabContainers.size >= 128) {
      const oldest = this.#tabContainers.keys().next().value;
      if (oldest !== undefined) this.#tabContainers.delete(oldest);
    }
    this.#tabContainers.set(tabId, String(cookieStoreId).slice(0, 64));
  }

  #resolveAuthoritativeStore(tid, result, verifiedCookieStoreId) {
    // Strictly trust ONLY browser-verified ownership (verified tabs.list lookup, browser reply metadata, or previously verified cache)
    const storeId = verifiedCookieStoreId
      ?? (result && typeof result.cookieStoreId === 'string' && result.cookieStoreId ? result.cookieStoreId : null)
      ?? (Number.isInteger(tid) ? (this.#tabContainers.get(tid) ?? null) : null);
    if (storeId && Number.isInteger(tid)) {
      this.#rememberTabContainer(tid, storeId);
    }
    return storeId;
  }

  #observeLiveResult(method, params, result, verifiedCookieStoreId = null) {
    if (!result || typeof result !== 'object') return;
    if (method === METHODS.TABS_LIST && Array.isArray(result)) {
      for (const t of result.slice(0, 128)) this.#rememberTabContainer(Number(t.tabId), t.cookieStoreId);
    } else if ((method === METHODS.TABS_OPEN || method === METHODS.TABS_OPEN_BG_WINDOW) && result.tabId !== undefined) {
      if (typeof result.cookieStoreId === 'string' && result.cookieStoreId) {
        this.#rememberTabContainer(Number(result.tabId), result.cookieStoreId);
      }
    } else if (method === METHODS.TABS_CLOSE) {
      this.#tabSnapshots.delete(Number(params.tabId));
      this.#tabContainers.delete(Number(params.tabId));
    } else if (method === METHODS.TABS_NAVIGATE) {
      const tid = Number(params.tabId);
      this.#tabSnapshots.delete(tid);
      const storeId = this.#resolveAuthoritativeStore(tid, result, verifiedCookieStoreId);
      if (!storeId) return; // Never trust caller-supplied cookieStoreId or guess firefox-default!
      this.#routineEngine.observeAction({
        kind: 'navigate',
        tabId: tid,
        cookieStoreId: storeId,
        url: result.url ?? params.url,
      });
    } else if (method === METHODS.PAGE_SNAPSHOT && Array.isArray(result.nodes)) {
      const tid = Number(params.tabId);
      if (this.#tabSnapshots.size >= 64 && !this.#tabSnapshots.has(tid)) {
        const oldest = this.#tabSnapshots.keys().next().value;
        if (oldest !== undefined) this.#tabSnapshots.delete(oldest);
      }
      this.#tabSnapshots.set(tid, result);
      const storeId = this.#resolveAuthoritativeStore(tid, result, verifiedCookieStoreId);
      if (!storeId) return;
      this.#routineEngine.observePage({ url: result.url, cookieStoreId: storeId, viewMode: 'act', humanGate: result.humanGate, snapshot: result });
    } else if (method === METHODS.PAGE_DIFF) {
      // page.diff re-snapshots & resets @eN refs on the tab; drop cached prior snapshot to prevent ref drift
      this.#tabSnapshots.delete(Number(params.tabId));
    } else if (method === METHODS.MEMORY_GC_TABS && Array.isArray(result.discarded)) {
      for (const discardedTabId of result.discarded) {
        this.#tabSnapshots.delete(Number(discardedTabId));
      }
    } else if (method === METHODS.PAGE_READ && !params.passive) {
      const tid = Number(params.tabId);
      const storeId = this.#resolveAuthoritativeStore(tid, result, verifiedCookieStoreId);
      if (!storeId) return;
      this.#routineEngine.observePage({ url: result.url, cookieStoreId: storeId, viewMode: 'read', humanGate: result.humanGate });
      // Metadata-only read trace event (zero response text/markdown)
      this.#routineEngine.observeAction({
        kind: 'read',
        tabId: Number.isInteger(tid) ? tid : null,
        cookieStoreId: storeId,
        url: result.url ?? '',
      });
    } else if (method === METHODS.HAR_EXPORT && !params.passive) {
      const tid = Number.isInteger(Number(params.tabId)) && params.tabId !== undefined ? Number(params.tabId) : null;
      const storeId = this.#resolveAuthoritativeStore(tid, result, verifiedCookieStoreId);
      if (!storeId) return;
      const snap = tid !== null ? this.#tabSnapshots.get(tid) : null;
      // Metadata-only harExport trace event (zero bodies/headers)
      this.#routineEngine.observeAction({
        kind: 'harExport',
        tabId: tid,
        cookieStoreId: storeId,
        url: snap?.url ?? '',
      });
    } else if (method === METHODS.PAGE_ACT && result.ok) {
      const tid = Number(params.tabId);
      const snap = this.#tabSnapshots.get(tid) ?? null;
      const node = snap?.nodes?.find(n => n.ref === params.ref) ?? null;
      const storeId = this.#resolveAuthoritativeStore(tid, result, verifiedCookieStoreId);
      if (!storeId) return;
      const isSensitive = Boolean(params._sensitiveStep || result.redacted || node?.redacted || node?.inputType === 'password');
      this.#routineEngine.observeAction({
        kind: 'act',
        action: params.action,
        tabId: tid,
        cookieStoreId: storeId,
        url: snap?.url ?? '',
        node,
        snapshot: snap,
        deltaY: params.deltaY,
        key: params.key,
        redacted: isSensitive,
        ...(!isSensitive && params.value !== undefined ? { value: params.value } : {}),
      });
    }
  }

  close(reason = 'Bridge closed') {
    if (this.#closed) return;
    this.#closed = true;
    this.#tabSnapshots.clear();
    this.#tabContainers.clear();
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
