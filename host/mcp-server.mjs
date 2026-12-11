/**
 * Zero-dependency MCP (Model Context Protocol) JSON-RPC 2.0 server over stdio.
 * Strictly compliant with JSON-RPC 2.0 notifications (returns undefined for notifications
 * like `notifications/initialized`), handles `ping`, strips `op` before forwarding,
 * and validates `op` against each tool's declared enum.
 */

import { ERROR_CODES, METHODS, PROTOCOL_VERSION } from '../protocol/schema.mjs';

export const MCP_TOOLS = Object.freeze([
  {
    name: 'browser_read',
    description: 'Return token-compact Readability Markdown for a tab with numbered link index.',
    inputSchema: { type: 'object', required: ['tabId'], properties: { tabId: { type: 'integer' }, maxChars: { type: 'integer' } } },
  },
  {
    name: 'browser_snapshot',
    description: 'Return compact interactive ARIA tree with deterministic short-lived refs (@e1, @e2...) and fail-fast visibility/occlusion diagnostics.',
    inputSchema: { type: 'object', required: ['tabId'], properties: { tabId: { type: 'integer' }, maxNodes: { type: 'integer' }, includeHidden: { type: 'boolean' } } },
  },
  {
    name: 'browser_diff',
    description: 'Return incremental delta since the last snapshot on a tab (includes humanGate and URL reset transitions).',
    inputSchema: { type: 'object', required: ['tabId'], properties: { tabId: { type: 'integer' } } },
  },
  {
    name: 'browser_raw_html',
    description: 'Opt-in bounded raw HTML escape hatch (hard-capped at 128 KiB). Prefer browser_read or browser_snapshot.',
    inputSchema: { type: 'object', required: ['tabId'], properties: { tabId: { type: 'integer' }, maxChars: { type: 'integer' } } },
  },
  {
    name: 'browser_screenshot',
    description: 'Capture a bounded viewport, clipped rect, or full-page screenshot via native Gecko captureTab (works on background tabs without stealing focus) and return MCP image content plus dimensions.',
    inputSchema: {
      type: 'object',
      required: ['tabId'],
      properties: {
        tabId: { type: 'integer' },
        format: { type: 'string', enum: ['jpeg', 'png'] },
        quality: { type: 'integer' },
        scale: { type: 'number' },
        fullPage: { type: 'boolean' },
        maxBytes: { type: 'integer' },
        rect: {
          type: 'object',
          properties: {
            x: { type: 'integer' },
            y: { type: 'integer' },
            width: { type: 'integer' },
            height: { type: 'integer' },
          },
        },
      },
    },
  },
  {
    name: 'browser_act',
    description: 'Perform click, doubleClick, hover, fill, select, check, uncheck, pressKey, scroll, clickAt (x,y), or dragAndDrop (ref->targetRef or fromX,fromY->toX,toY); fails loudly if stale, hidden, disabled, or modal-obscured.',
    inputSchema: {
      type: 'object',
      required: ['tabId', 'action'],
      properties: {
        tabId: { type: 'integer' },
        ref: { type: 'string' },
        targetRef: { type: 'string' },
        action: { type: 'string', enum: ['click', 'doubleClick', 'hover', 'fill', 'select', 'check', 'uncheck', 'pressKey', 'scroll', 'clickAt', 'dragAndDrop'] },
        value: { type: 'string' },
        key: { type: 'string' },
        deltaY: { type: 'integer' },
        x: { type: 'number' },
        y: { type: 'number' },
        fromX: { type: 'number' },
        fromY: { type: 'number' },
        toX: { type: 'number' },
        toY: { type: 'number' },
        button: { type: 'integer' },
        clickCount: { type: 'integer' },
        steps: { type: 'integer' },
        expectedVersion: { type: 'integer' },
      },
    },
  },
  {
    name: 'browser_upload',
    description: 'Attach one or more local files from operator-allowlisted upload directories (--allow-upload-dir) to a @eN <input type="file"> control (deny-by-default; rejects symlinks, traversal, and paths outside allowedUploadDirs).',
    inputSchema: {
      type: 'object',
      required: ['tabId', 'ref', 'files'],
      properties: {
        tabId: { type: 'integer' },
        ref: { type: 'string' },
        files: { type: 'array', items: { type: 'string' } },
        expectedVersion: { type: 'integer' },
      },
    },
  },
  {
    name: 'browser_tabs',
    description: 'List, open (background by default), openBackgroundWindow (minimized), navigate, close, or hand off a tab to a visible window for human auth/verification.',
    inputSchema: { type: 'object', required: ['op'], properties: { op: { type: 'string', enum: ['list', 'open', 'openBackgroundWindow', 'close', 'navigate', 'handoffHuman'] }, tabId: { type: 'integer' }, url: { type: 'string' }, cookieStoreId: { type: 'string' }, reason: { type: 'string' } } },
  },
  {
    name: 'browser_containers',
    description: 'List, create, or remove Firefox/Floorp Multi-Account Containers (contextualIdentities).',
    inputSchema: { type: 'object', required: ['op'], properties: { op: { type: 'string', enum: ['list', 'create', 'remove'] }, name: { type: 'string' }, color: { type: 'string' }, icon: { type: 'string' }, cookieStoreId: { type: 'string' } } },
  },
  {
    name: 'browser_cookies',
    description: 'List, set, remove, exportJar, or importJar cookies natively scoped by Firefox/Floorp container cookieStoreId (zero DevTools).',
    inputSchema: { type: 'object', required: ['op'], properties: { op: { type: 'string', enum: ['list', 'set', 'remove', 'exportJar', 'importJar'] }, url: { type: 'string' }, domain: { type: 'string' }, path: { type: 'string' }, name: { type: 'string' }, value: { type: 'string' }, secure: { type: 'boolean' }, httpOnly: { type: 'boolean' }, cookieStoreId: { type: 'string' }, cookies: { type: 'array' } } },
  },
  {
    name: 'browser_prefs',
    description: 'Read, list, write, snapshot, or restore Floorp/Firefox about:config preferences via Services.prefs (writes require explicit privileged policy).',
    inputSchema: { type: 'object', required: ['op'], properties: { op: { type: 'string', enum: ['get', 'list', 'set', 'snapshot', 'restore'] }, name: { type: 'string' }, value: {}, prefix: { type: 'string' }, limit: { type: 'integer' }, snapshotId: { type: 'string' } } },
  },
  {
    name: 'browser_addons',
    description: 'List, install from validated allowlisted path, enable/disable, or uninstall extensions via Gecko AddonManager (mutations require explicit privileged policy).',
    inputSchema: { type: 'object', required: ['op'], properties: { op: { type: 'string', enum: ['list', 'install', 'setEnabled', 'uninstall'] }, addonId: { type: 'string' }, filePath: { type: 'string' }, enabled: { type: 'boolean' }, temporary: { type: 'boolean' } } },
  },
  {
    name: 'browser_har',
    description: 'Export paginated HAR 1.2 archive (under 1 MiB transport budget), inspect stats, configure ceilings, or clear the bounded HAR ring buffer.',
    inputSchema: { type: 'object', required: ['op'], properties: { op: { type: 'string', enum: ['export', 'stats', 'configure', 'clear'] }, tabId: { type: 'integer' }, cookieStoreId: { type: 'string' }, scrubSecrets: { type: 'boolean' }, cursor: { type: 'integer' }, maxBytes: { type: 'integer' }, maxEntries: { type: 'integer' }, maxTotalBytes: { type: 'integer' }, maxBodyBytesPerEntry: { type: 'integer' }, captureBodies: { type: 'boolean' } } },
  },
  {
    name: 'browser_memory',
    description: 'Inspect RSS, heap, bounded HAR utilization, WeakRef count, or hibernate idle background tabs.',
    inputSchema: { type: 'object', required: ['op'], properties: { op: { type: 'string', enum: ['stats', 'hibernate'] }, idleMs: { type: 'integer' } } },
  },
  {
    name: 'browser_run_agent',
    description: 'Trigger the browser-embedded agent task runner on a tab with strict token and step budgets.',
    inputSchema: { type: 'object', required: ['tabId', 'prompt'], properties: { tabId: { type: 'integer' }, prompt: { type: 'string' }, viewMode: { type: 'string', enum: ['read', 'act', 'diff'] }, tokenBudget: { type: 'integer' }, maxSteps: { type: 'integer' } } },
  },
  {
    name: 'browser_wait',
    description: 'Event-driven bounded wait for a URL substring, page text, or actionable semantic element (role/label) without polling leaks.',
    inputSchema: { type: 'object', required: ['tabId'], properties: { tabId: { type: 'integer' }, timeoutMs: { type: 'integer' }, urlContains: { type: 'string' }, textContains: { type: 'string' }, role: { type: 'string' }, labelContains: { type: 'string' } } },
  },
  {
    name: 'browser_routines',
    description: 'Record, auto-suggest, compile, run (zero-LLM fast path with 3-tier self-healing, interactive pauseForHeal, dryRunHeals, & transactional auto-patching), resume after human gate or heal pause, rollback revisions, or inspect container-scoped per-origin site memory.',
    inputSchema: {
      type: 'object',
      required: ['op'],
      properties: {
        op: { type: 'string', enum: ['recordStart', 'recordStop', 'suggest', 'list', 'get', 'save', 'delete', 'run', 'resume', 'rollback', 'siteMemory'] },
        routineId: { type: 'string' },
        id: { type: 'string' },
        name: { type: 'string' },
        description: { type: 'string' },
        reason: { type: 'string' },
        tabId: { type: 'integer' },
        cookieStoreId: { type: 'string' },
        runId: { type: 'string' },
        healRef: { type: 'string' },
        expectedSnapshotVersion: { type: 'integer' },
        routine: { type: 'object' },
        args: { type: 'object' },
        autoHeal: { type: 'boolean' },
        autoPatch: { type: 'boolean' },
        dryRunHeals: { type: 'boolean' },
        pauseForHeal: { type: 'boolean' },
        allowHealDestructive: { type: 'boolean' },
        autoSave: { type: 'boolean' },
        version: { type: 'integer' },
        origin: { type: 'string' },
        minOccurrences: { type: 'integer' },
        minSteps: { type: 'integer' },
        maxSuggestions: { type: 'integer' },
        minConfidence: { type: 'number' },
        ambiguityMargin: { type: 'number' },
      },
    },
  },
]);

const TOOL_OP_MAP = Object.freeze({
  browser_tabs: {
    list: METHODS.TABS_LIST,
    open: METHODS.TABS_OPEN,
    openBackgroundWindow: METHODS.TABS_OPEN_BG_WINDOW,
    close: METHODS.TABS_CLOSE,
    navigate: METHODS.TABS_NAVIGATE,
    handoffHuman: METHODS.TABS_HANDOFF_HUMAN,
  },
  browser_containers: {
    list: METHODS.CONTAINERS_LIST,
    create: METHODS.CONTAINERS_CREATE,
    remove: METHODS.CONTAINERS_REMOVE,
  },
  browser_cookies: {
    list: METHODS.COOKIES_LIST,
    set: METHODS.COOKIES_SET,
    remove: METHODS.COOKIES_REMOVE,
    exportJar: METHODS.COOKIES_EXPORT_JAR,
    importJar: METHODS.COOKIES_IMPORT_JAR,
  },
  browser_prefs: {
    get: METHODS.PREFS_GET,
    list: METHODS.PREFS_LIST,
    set: METHODS.PREFS_SET,
    snapshot: METHODS.PREFS_SNAPSHOT,
    restore: METHODS.PREFS_RESTORE,
  },
  browser_addons: {
    list: METHODS.ADDONS_LIST,
    install: METHODS.ADDONS_INSTALL,
    setEnabled: METHODS.ADDONS_SET_ENABLED,
    uninstall: METHODS.ADDONS_UNINSTALL,
  },
  browser_har: {
    export: METHODS.HAR_EXPORT,
    stats: METHODS.HAR_STATS,
    configure: METHODS.HAR_CONFIGURE,
    clear: METHODS.HAR_CLEAR,
  },
  browser_memory: {
    stats: METHODS.MEMORY_STATS,
    hibernate: METHODS.MEMORY_GC_TABS,
  },
  browser_routines: {
    recordStart: METHODS.ROUTINES_RECORD_START,
    recordStop: METHODS.ROUTINES_RECORD_STOP,
    suggest: METHODS.ROUTINES_SUGGEST,
    list: METHODS.ROUTINES_LIST,
    get: METHODS.ROUTINES_GET,
    save: METHODS.ROUTINES_SAVE,
    delete: METHODS.ROUTINES_DELETE,
    run: METHODS.ROUTINES_RUN,
    resume: METHODS.ROUTINES_RESUME,
    rollback: METHODS.ROUTINES_ROLLBACK,
    siteMemory: METHODS.ROUTINES_SITE_MEMORY,
  },
});

function mapToolToRpc(toolName, args = {}) {
  const { op, ...cleanParams } = args ?? {};
  switch (toolName) {
    case 'browser_read': return [METHODS.PAGE_READ, cleanParams];
    case 'browser_snapshot': return [METHODS.PAGE_SNAPSHOT, cleanParams];
    case 'browser_diff': return [METHODS.PAGE_DIFF, cleanParams];
    case 'browser_raw_html': return [METHODS.PAGE_RAW_HTML, cleanParams];
    case 'browser_screenshot': return [METHODS.PAGE_SCREENSHOT, cleanParams];
    case 'browser_act': return [METHODS.PAGE_ACT, cleanParams];
    case 'browser_upload': return [METHODS.PAGE_UPLOAD, cleanParams];
    case 'browser_wait': return [METHODS.PAGE_WAIT_FOR, cleanParams];
    case 'browser_run_agent': return [METHODS.AGENT_RUN, cleanParams];
    default: {
      if (!Object.hasOwn(TOOL_OP_MAP, toolName)) return [null, cleanParams];
      const table = TOOL_OP_MAP[toolName];
      const rpcMethod = typeof op === 'string' && Object.hasOwn(table, op) ? table[op] : null;
      return [rpcMethod, cleanParams];
    }
  }
}

export function createMcpHandler(runtime) {
  return async function handleMcpMessage(msg) {
    // JSON-RPC 2.0 notifications omit `id` — MUST NOT send any reply!
    const isNotification = msg?.id === undefined;
    if (isNotification) {
      return undefined;
    }

    const id = msg.id;
    if (msg?.method === 'ping') {
      return { jsonrpc: '2.0', id, result: {} };
    }
    if (msg?.method === 'initialize') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: '2024-11-05',
          serverInfo: { name: 'floorp-agent-native', version: PROTOCOL_VERSION },
          capabilities: { tools: {} },
        },
      };
    }
    if (msg?.method === 'tools/list') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          tools: MCP_TOOLS.map(({ name, description, inputSchema }) => ({ name, description, inputSchema })),
        },
      };
    }
    if (msg?.method === 'tools/call') {
      const toolName = msg?.params?.name;
      const args = msg?.params?.arguments ?? {};
      const [rpcMethod, rpcParams] = mapToolToRpc(toolName, args);
      if (!rpcMethod) {
        return {
          jsonrpc: '2.0',
          id,
          error: { code: ERROR_CODES.INVALID_PARAMS, message: `Unknown MCP tool or unsupported op for "${String(toolName)}"` },
        };
      }
      const rpcRes = await runtime.handleJsonRpc({ jsonrpc: '2.0', id, method: rpcMethod, params: rpcParams });
      if (rpcRes.error) {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            isError: true,
            content: [{ type: 'text', text: JSON.stringify(rpcRes.error) }],
          },
        };
      }
      if (rpcMethod === METHODS.PAGE_SCREENSHOT && rpcRes.result && typeof rpcRes.result.data === 'string') {
        const { data, mimeType, ...meta } = rpcRes.result;
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [
              { type: 'image', data, mimeType: mimeType || 'image/jpeg' },
              { type: 'text', text: JSON.stringify(meta, null, 2) },
            ],
          },
        };
      }
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(rpcRes.result, null, 2) }],
        },
      };
    }
    return { jsonrpc: '2.0', id, error: { code: ERROR_CODES.METHOD_NOT_FOUND, message: `Unsupported MCP method: ${String(msg?.method)}` } };
  };
}
