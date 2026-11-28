# Architecture, Threat Model & Gecko Attachment Guide

## Why Privileged Gecko Internals Instead of CDP or WebDriver BiDi

Chromium automation tools (`vercel-labs/agent-browser`, Playwright, Stagehand) rely on Chrome DevTools Protocol (CDP) or WebDriver BiDi. WebDriver BiDi is an excellent zero-setup standard for cross-browser testing, but neither CDP nor BiDi exposes Firefox Multi-Account Containers (`contextualIdentities`), arbitrary `about:config` (`Services.prefs`) snapshot/restore, programmatic extension lifecycle (`AddonManager`), or an embedded in-browser sidebar agent runner.

This project uses standard Mozilla Gecko interfaces (`ExtensionAPI`, `JSWindowActorParent`/`JSWindowActorChild`, `resource://` protocol substitution, `Services.prefs`, `AddonManager`, `browser.contextualIdentities`, `browser.cookies`, `webRequest.filterResponseData`, and 4-byte LE Native Messaging).

## Threat Model & Prompt-Injection Blast Radius

Allowing an AI agent to browse untrusted web pages while holding browser-level privileges creates a prompt-injection risk. This stack applies defense in depth:

1. **Least-privilege default capability policy (`protocol/capabilities.mjs`):** `native-host`, `daemon`, and `mcp` grant only `SAFE_DEFAULT_CAPABILITIES` (read, act, tabs, containers, HAR, agent, and read-only prefs/add-ons). Mutating `prefs.set`, `addons.install`/`setEnabled`/`uninstall`, and `cookies.*` require explicit operator opt-in (`--allow-privileged`).
2. **Resolved-target container scoping:** When `allowedContainerIds` is configured on a policy, both `FloorpNativeRuntime` and `LiveNativeMessagingBridge` verify the target tab's actual `cookieStoreId`, every destination inside `cookies.importJar`, and filter `tabs.list`, `cookies.list`, and `har.export` strictly to granted stores.
3. **Password redaction:** `<input type="password">` values are never copied into ARIA snapshots, incremental diffs, raw HTML serialization, or `page.act` (`fill`) replies.
4. **Add-on path safety:** `validateAddonInstallPath` rejects UNC/SMB paths (`\\server\share`), relative paths, `..` traversal, null bytes, and symlinks, and denies installation by default unless the operator configures `extensions.agentNative.allowedAddonDirs`.
5. **Local HTTP & IPC hardening:** The Workbench HTTP server validates loopback `Host` (DNS rebinding guard), `Origin`, CSP `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, and a constant-time per-boot `X-Agent-Token` on all `/api/*` endpoints (including non-mutating `GET /api/state`). Unix IPC sockets are created in a `0o700` user-private directory (`XDG_RUNTIME_DIR` or `~/.local/state/floorp-agent-native`) with `0o600` mode, refuse to unlink an active live daemon socket, and support per-session `authToken` verification.

## Bounded-Memory Guards (Offline Verified; Live Gecko Pending)

1. **Streaming HAR 1.2 Ring Buffer (`har-buffer/ring-buffer.mjs`, `addon/background.js`):**
   - Enforces finite `maxEntries`, `maxTotalBytes`, `maxBodyBytesPerEntry`, and a 4 MiB global inflight capture budget (`NaN`-proof via `clampFiniteInt`).
   - Attaches `webRequest.filterResponseData` in `onHeadersReceived` only for non-3xx textual responses, disconnects the filter immediately upon reaching the byte ceiling so large downloads/SSE streams bypass extension JS, and paginates `har.export` under 850 KiB so replies fit inside Firefox's 1 MiB Native Messaging limit.
2. **`WeakRef` DOM Ref Registry & Bounded Traversal (`addon/actors/AgentNativeChild.sys.mjs`, `snapshot-engine/aria-tree.mjs`):**
   - Uses `Map<string, WeakRef<Element>>` cleared on `pagehide`, `didDestroy`, and re-snapshot.
   - Uses incremental `TreeWalker` with `NodeFilter.FILTER_REJECT` (pruning `<script>`, `<style>`, `<svg>`, `<nav>`, `<footer>`) and hard visited-node (`6,000`) and output-char budgets — never calling `querySelectorAll('*')` or serializing unbounded `outerHTML`.
   - Uses `Cu.cloneInto(..., this.contentWindow)` for Xray-safe content event/scroll dispatch and registers `resource://floorp-agent-native/` so Fission content processes load unpacked actors cleanly.
3. **Native Messaging & IPC Lifecycle (`host/native-messaging.mjs`, `host/live-bridge.mjs`, `host/ipc-server.mjs`):**
   - Consumes frame bytes before `JSON.parse` so corrupt frames cannot wedge the decoder; dispatches coalesced frames concurrently; uses UUID bridge correlation IDs and per-port closure checks so reconnects cannot miscorrelate replies.
   - Enforces max concurrent IPC clients (`64`), idle socket timeouts, streaming `StringDecoder('utf8')`, per-line byte caps, and backpressure pause/resume.

## Human-in-the-Loop Gate Handoff

This project does **not** perform CAPTCHA solving, anti-bot evasion, or fingerprint spoofing. When structural challenge signals are detected, `humanGate.detected = true` is reported across `read`, `snapshot`, and `diff` views, and `tabs.handoffHuman` restores/focuses that tab for manual completion.

## 5. Procedural Routine Compilation, 3-Tier Self-Healing & Site Memory (`routines/`)

Recurring website tasks compile down into deterministic zero-LLM playbooks instead of repeating full LLM navigation on every visit:

1. **Multi-Signal Semantic Anchors (`routines/anchor.mjs`):** Each `act` step stores `{ role, tag, label, labelTokens, name, hrefPath, inputType, headings, neighbors, destructive, isPassword }`. URL matching uses a ReDoS-free wildcard matcher (`matchUrlPattern`, no dynamic `RegExp` construction).
2. **Trace Recording & Auto-Pattern Mining (`routines/compiler.mjs`):** A bounded passive trace ring (default 400 events, password values scrubbed on ingestion) detects recurring 2–8 step workflows across runs (`routines.suggest`) and auto-parameterizes any `fill`/`select` input whose value differed across occurrences.
3. **3-Tier Self-Healing & Versioned Auto-Patching (`routines/runner.mjs`, `routines/store.mjs`):**
   - **Tier 0:** Exact semantic match (`0` LLM calls).
   - **Tier 1:** Deterministic multi-signal scorer (`0` LLM calls) requiring `confidence >= 0.68`, runner-up `ambiguityMargin >= 0.12`, compatible role family, matching password/non-password boundary, and destructive-action refusal unless `allowHealDestructive: true`.
   - **Tier 2:** Optional single-step pluggable `healer` callback receiving only the broken step + compact `@eN` snapshot.
   - Every verified heal records a versioned revision (capped at 10 revisions/routine, 100 routines, 50 steps/routine) so future runs revert to Tier 0 and operators can `routines.rollback` anytime.
   - Every step dispatches through the session's policy-enforcing RPC handler (preserving container isolation, least-privilege defaults, and human-gate pause/resume checkpoints).
4. **Event-Driven `page.waitFor` & Site Memory (`routines/site-memory.mjs`):** Live Gecko `AgentNativeChild.sys.mjs` implements `AgentNative:WaitFor` using a 25 ms-coalesced `MutationObserver` + shared node visit budget + unconditional cleanup on match, timeout, `pagehide`, and `didDestroy`. `BoundedSiteMemory` caches per-origin preferred view modes, known human-gate patterns, and linked routines in a strict 64-origin LRU.
