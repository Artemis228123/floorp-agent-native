/**
 * Zero-dependency MCP (Model Context Protocol) JSON-RPC server over stdio.
 * Exposes native Floorp/Gecko capabilities cleanly to Codex, Antigravity, Claude Code, or Cursor.
 */

import { METHODS, PROTOCOL_VERSION } from '../protocol/schema.mjs';

export const MCP_TOOLS = Object.freeze([
  {
    name: 'browser_read',
    description: 'Return token-compact Readability Markdown for a tab (~85-95% fewer tokens than raw HTML) with numbered link index.',
    inputSchema: { type: 'object', required: ['tabId'], properties: { tabId: { type: 'integer' }, maxChars: { type: 'integer' } } },
    rpcMethod: METHODS.PAGE_READ,
  },
  {
    name: 'browser_snapshot',
    description: 'Return compact interactive ARIA tree with deterministic short-lived refs (@e1, @e2...) and fail-fast visibility/occlusion diagnostics.',
    inputSchema: { type: 'object', required: ['tabId'], properties: { tabId: { type: 'integer' }, maxNodes: { type: 'integer' } } },
    rpcMethod: METHODS.PAGE_SNAPSHOT,
  },
  {
    name: 'browser_diff',
    description: 'Return incremental delta since the last snapshot on a tab so multi-step loops only pay tokens for what changed.',
    inputSchema: { type: 'object', required: ['tabId'], properties: { tabId: { type: 'integer' } } },
    rpcMethod: METHODS.PAGE_DIFF,
  },
  {
    name: 'browser_act',
    description: 'Perform a click or fill on a @eN element ref; fails loudly if stale, hidden, disabled, or obscured by a modal.',
    inputSchema: { type: 'object', required: ['tabId', 'ref', 'action'], properties: { tabId: { type: 'integer' }, ref: { type: 'string' }, action: { type: 'string' }, value: { type: 'string' }, expectedVersion: { type: 'integer' } } },
    rpcMethod: METHODS.PAGE_ACT,
  },
  {
    name: 'browser_tabs',
    description: 'List, open (focus-free background by default), navigate, close, or hand off a tab to a visible window for human auth/verification.',
    inputSchema: { type: 'object', required: ['op'], properties: { op: { type: 'string', enum: ['list', 'open', 'close', 'navigate', 'handoffHuman'] }, tabId: { type: 'integer' }, url: { type: 'string' }, cookieStoreId: { type: 'string' }, reason: { type: 'string' } } },
  },
  {
    name: 'browser_containers',
    description: 'List, create, or remove Firefox/Floorp Multi-Account Containers (contextualIdentities).',
    inputSchema: { type: 'object', required: ['op'], properties: { op: { type: 'string', enum: ['list', 'create', 'remove'] }, name: { type: 'string' }, color: { type: 'string' }, icon: { type: 'string' }, cookieStoreId: { type: 'string' } } },
  },
  {
    name: 'browser_cookies',
    description: 'List, set, or remove cookies natively scoped by Firefox/Floorp container cookieStoreId (zero DevTools).',
    inputSchema: { type: 'object', required: ['op'], properties: { op: { type: 'string', enum: ['list', 'set', 'remove'] }, domain: { type: 'string' }, name: { type: 'string' }, value: { type: 'string' }, cookieStoreId: { type: 'string' } } },
  },
  {
    name: 'browser_prefs',
    description: 'Read, write, snapshot, or restore any Floorp/Firefox about:config preference via Services.prefs.',
    inputSchema: { type: 'object', required: ['op'], properties: { op: { type: 'string', enum: ['get', 'set', 'snapshot', 'restore'] }, name: { type: 'string' }, value: {}, prefix: { type: 'string' }, snapshotId: { type: 'string' } } },
  },
  {
    name: 'browser_addons',
    description: 'List, install from local path, enable/disable, or uninstall extensions via Gecko AddonManager.',
    inputSchema: { type: 'object', required: ['op'], properties: { op: { type: 'string', enum: ['list', 'install', 'setEnabled', 'uninstall'] }, addonId: { type: 'string' }, filePath: { type: 'string' }, enabled: { type: 'boolean' }, temporary: { type: 'boolean' } } },
  },
  {
    name: 'browser_har',
    description: 'Export zero-DevTools HAR 1.2 archive, inspect memory utilization stats, configure ceilings, or clear the bounded HAR ring buffer.',
    inputSchema: { type: 'object', required: ['op'], properties: { op: { type: 'string', enum: ['export', 'stats', 'configure', 'clear'] }, tabId: { type: 'integer' }, scrubSecrets: { type: 'boolean' }, maxEntries: { type: 'integer' }, maxTotalBytes: { type: 'integer' } } },
  },
  {
    name: 'browser_memory',
    description: 'Inspect RSS, heap, bounded HAR utilization, WeakMap ref count, or hibernate idle background tabs.',
    inputSchema: { type: 'object', required: ['op'], properties: { op: { type: 'string', enum: ['stats', 'hibernate'] }, idleMs: { type: 'integer' } } },
  },
  {
    name: 'browser_run_agent',
    description: 'Trigger the browser-embedded agent task runner on a tab with strict token and step budgets.',
    inputSchema: { type: 'object', required: ['tabId', 'prompt'], properties: { tabId: { type: 'integer' }, prompt: { type: 'string' }, viewMode: { type: 'string', enum: ['read', 'act', 'diff'] }, tokenBudget: { type: 'integer' } } },
    rpcMethod: METHODS.AGENT_RUN,
  },
]);

function mapToolToRpc(toolName, args = {}) {
  const op = args.op;
  switch (toolName) {
    case 'browser_read': return [METHODS.PAGE_READ, args];
    case 'browser_snapshot': return [METHODS.PAGE_SNAPSHOT, args];
    case 'browser_diff': return [METHODS.PAGE_DIFF, args];
    case 'browser_act': return [METHODS.PAGE_ACT, args];
    case 'browser_run_agent': return [METHODS.AGENT_RUN, args];
    case 'browser_tabs': return [`tabs.${op}`, args];
    case 'browser_containers': return [`containers.${op}`, args];
    case 'browser_cookies': return [`cookies.${op}`, args];
    case 'browser_prefs': return [`prefs.${op}`, args];
    case 'browser_addons': return [`addons.${op}`, args];
    case 'browser_har': return [`har.${op}`, args];
    case 'browser_memory': return [op === 'hibernate' ? METHODS.MEMORY_GC_TABS : METHODS.MEMORY_STATS, args];
    default: return [null, args];
  }
}

export function createMcpHandler(runtime) {
  return async function handleMcpMessage(msg) {
    const id = msg?.id ?? null;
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
        return { jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown MCP tool: ${String(toolName)}` } };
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
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(rpcRes.result, null, 2) }],
        },
      };
    }
    return { jsonrpc: '2.0', id, error: { code: -32601, message: `Unsupported MCP method: ${String(msg?.method)}` } };
  };
}
