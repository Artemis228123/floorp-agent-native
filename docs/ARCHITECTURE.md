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

## Compiled Routines, 3-Tier Self-Healing & Site Memory (`routines/`)

Recurring website tasks compile down into deterministic zero-LLM playbooks instead of repeating full LLM navigation on every visit:

1. **Multi-Signal Semantic Anchors (`routines/anchor.mjs`):** Each `act` step stores `{ role, tag, label, labelTokens, name, hrefPath, inputType, headings, neighbors, destructive, isPassword }`. Role compatibility compares strict ARIA role families only (never raw HTML tags) and blocks crossing password/non-password boundaries. URL matching uses a ReDoS-free wildcard matcher (`matchUrlPattern`, no dynamic `RegExp` construction).
2. **Trace Recording & Auto-Pattern Mining (`routines/compiler.mjs`):** A bounded passive trace ring (default 400 events) scrubs password fill values, suppresses printable `pressKey` characters on password inputs, strips sensitive URL query parameters, and captures metadata-only `read`/`harExport` steps (zero response bodies). `routines.suggest` partitions streams strictly by `(cookieStoreId, tabId)` before mining recurring 2–8 step workflows and auto-parameterizing varying inputs.
3. **3-Tier Self-Healing & Transactional Auto-Patching (`routines/runner.mjs`, `routines/store.mjs`):**
   - **Tier 0:** Exact semantic match (`0` LLM calls) requiring non-empty identifying evidence (`label`, `name`, or `hrefPath`), a single unambiguous match, and live origin/URL pattern verification.
   - **Tier 1:** Deterministic multi-signal scorer (`0` LLM calls) requiring `confidence >= 0.68`, runner-up `ambiguityMargin >= 0.12`, compatible role family, matching password boundary, and destructive-action refusal unless `allowHealDestructive === true`.
   - **Tier 2:** Single-step agent repair available both via in-process JS `healer` callback AND over MCP/CLI via `pauseForHeal: true` -> `status: 'awaiting_heal'` -> `routines.resume({ runId, healRef })`. Every Tier-2 candidate is validated through `validateHealedCandidate` before execution.
   - **Transactional Verified Commit:** Self-heal patches are buffered in memory and committed atomically via optimistic `patchStepsBatch(id, expectedVersion, patches)` **only** after the entire routine completes and passes all `assert`/`postCondition` steps (or skipped on `dryRunHeals: true`). Revision history is capped at 10 revisions/routine (100 routines, 50 steps/routine) with `routines.rollback`.
4. **Event-Driven `page.waitFor` & Container-Scoped Site Memory (`addon/actors/AgentNativeChild.sys.mjs`, `routines/site-memory.mjs`):** Live Gecko `AgentNativeChild.sys.mjs` implements `AgentNative:WaitFor` using privileged `Timer.sys.mjs`, `Cu.exportFunction`-bridged `MutationObserver`s across `doc.documentElement` and open Shadow DOM roots (capped at 16 observers, 25 ms coalescing, shared 6,000-node visit budget), and unconditional cleanup on match, error, timeout, `pagehide`, and `didDestroy`. `LiveNativeMessagingBridge` automatically extends its call timeout (`Math.max(timeoutMs, waitMs + 5000)`) for long `page.waitFor` operations. `BoundedSiteMemory` partitions entries by `(cookieStoreId, origin)` inside a 64-entry LRU and derives linked routines live from the bounded store.

### Phase 3 Routine Threat Model

- **Cross-Origin Redirect & Credential Injection:** Every `act` step validates the live snapshot's origin and `urlPattern` before resolving anchors or injecting runtime `args` (such as passwords), unless a step explicitly sets `allowCrossOrigin: true`.
- **Container Isolation & ID-Collision Overwrites:** In container-scoped sessions (`allowedContainerIds`), `RoutineEngine` requires an explicit allowed `cookieStoreId` on saved routines, checks BOTH incoming payloads AND any existing canonical routine ID before upsert/overwrite (preventing cross-container revision disclosure), isolates `routines.recordStart`/`recordStop` capture streams, and filters `routines.siteMemory` strictly to granted containers.
- **Paused Checkpoint Integrity:** Paused runs (human gates and `awaiting_heal`) are capped at 32 entries with a 15-minute TTL and pin the exact routine version; `routines.resume` rejects stale checkpoints if the routine was edited or deleted while paused.
- **Explicit Disk Persistence (`--routines-file`):** Zero implicit disk writes occur by default. When `--routines-file <path>` is explicitly supplied to `serve`, `daemon`, `native-host`, or `mcp`, writes reject symlinks, acquire an exclusive `.lock` file, verify the on-disk `generation` counter to prevent silent lost updates between concurrent writers, and write atomically through an `O_CREAT|O_EXCL` `0o600` temp file.
- **Lexical Destructive-Guard Limits:** `DESTRUCTIVE_LABEL_RE` catches common English destructive verbs (delete, remove, purge, transfer, pay, checkout, etc.) and enforces `destructive: Boolean(a.destructive) || isDestructiveLabel(a.label)` so callers cannot clear the flag on a destructive label. Non-English or domain-specific high-impact buttons cannot be inferred lexically; mark them `destructive: true` explicitly, run with `dryRunHeals: true`, or attach `postCondition`/`assert` checks.
