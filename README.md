# Gecko Agent-Native (Floorp & Firefox ESR)

Control Firefox Unbranded ESR and Floorp directly from AI agents without DevTools or Chrome DevTools Protocol (CDP). It pairs a privileged Gecko Experiment add-on and per-tab `JSWindowActor` bridge with a token-compact page reader, a bounded-memory HAR 1.2 ring buffer, an embedded agent sidebar, and a local Named Pipe / Unix Socket / MCP host broker.

![Gecko Agent-Native desktop workbench](docs/images/desktop.png)

<details>
<summary>Mobile layout (390×844)</summary>

![Gecko Agent-Native mobile layout](docs/images/mobile.png)

</details>

## Quickstart

Requires Node.js v24 (for the unflagged `--permission` benchmark; core CLI and MCP commands also work on Node 22+) with zero npm packages to install.

```sh
# Offline unit + integration tests + permission-scoped simulator benchmark:
node --test tests/unit/*.test.mjs tests/integration/*.test.mjs
node --permission --allow-fs-read=. benchmark.mjs

# Live real-world E2E suite (requires an installed Floorp / Firefox ESR / Dev / Nightly binary
# and outbound HTTPS access to Wikipedia and Hacker News; makes zero registry edits):
node --test tests/e2e/real-floorp.test.mjs

# Launch an isolated live Floorp/Gecko session in Terminal 1 (least-privilege by default;
# runs in the foreground until Ctrl-C or browser exit — add --allow-privileged only if you need prefs.set/addons.install/cookies.*):
#   bash/zsh:   export FLOORP_AGENT_TOKEN="$(openssl rand -hex 24)"
#   PowerShell: $env:FLOORP_AGENT_TOKEN = "replace-with-a-random-secret"
node bin/cli.mjs launch --browser floorp --headless --session live

# In Terminal 2 (with the same FLOORP_AGENT_TOKEN env var set — or --token-file <0600-path>):
node bin/cli.mjs doctor --session live --json
node bin/cli.mjs rpc system.health '{}' --session live
node bin/cli.mjs serve --port 4399
```

### Zero-Registry Isolated Launch vs. Permanent Profile Attachment

- **Recommended (Zero Registry, Zero Daily-Profile Risk):** `node bin/cli.mjs launch [--browser floorp] [--headless] [--session <name>] [--allow-privileged] [--profile ./isolated-profile]` builds the add-on `.xpi` in pure Node.js, configures `extensions.agentNative.directHostConfig` inside an isolated profile directory (refusing primary `~/.floorp`, `~/.mozilla/firefox`, or `%APPDATA%\Floorp\Profiles` roots even across symlinked ancestors), checks the IPC endpoint before spawning, waits for a private `O_CREAT|O_EXCL` `0o600` readiness handshake bound to a per-launch nonce before sending `FLOORP_AGENT_TOKEN` (which is inherited strictly via env var and never written to `user.js`/`prefs.js`), and connects directly to `bin/cli.mjs native-host` via Gecko's `Subprocess.sys.mjs`.
- **Manual / Permanent Profile Attachment:** Never attach privileged Experiment APIs to your primary daily-driver profile. Stage a self-contained host bundle first:

```sh
node bin/cli.mjs install-plan --write-dir ./staged-floorp-host
```

Then copy `staged-floorp-host/user.js` into a duplicated profile directory, register `floorp_agent_native.json` (Windows: import `register-windows.reg`; Linux: `~/.mozilla/native-messaging-hosts/`; macOS: `~/Library/Application Support/Mozilla/NativeMessagingHosts/`), load `addon/manifest.json` via `about:debugging`, and verify with `node bin/cli.mjs doctor`.

### MCP Client Configuration & CLI RPC Examples

Add to Claude Desktop, Cursor, or any stdio MCP client (omit `--connect` to test against the offline simulator; on macOS/Linux pass `~/.local/state/floorp-agent-native/live.sock` or `$XDG_RUNTIME_DIR/floorp-agent-native/live.sock` instead of the Windows Named Pipe):

```json
{
  "mcpServers": {
    "gecko-agent-native": {
      "command": "node",
      "args": ["/path/to/floorp-agent-native/bin/cli.mjs", "mcp", "--connect", "\\\\.\\pipe\\floorp-agent-native-live", "--token", "your-session-token"]
    }
  }
}
```

Direct CLI JSON-RPC examples (auto-discovers the default `live` pipe when `--connect` is omitted; pass `--allow-privileged --token "$FLOORP_AGENT_TOKEN"` when starting `daemon` or `native-host` if you intentionally want `prefs.set`, `addons.install`, or `cookies.*`):

```sh
# Optional: start an authenticated daemon with privileged prefs/cookies/add-ons enabled:
node bin/cli.mjs daemon --session live --allow-privileged --token "$FLOORP_AGENT_TOKEN"

node bin/cli.mjs rpc tabs.open '{"url":"https://example.org","cookieStoreId":"firefox-container-1"}'
node bin/cli.mjs rpc page.snapshot '{"tabId":1}'
node bin/cli.mjs rpc page.act '{"tabId":1,"ref":"@e1","action":"click"}'
node bin/cli.mjs rpc page.waitFor '{"tabId":1,"role":"button","labelContains":"Continue","timeoutMs":5000}'
node bin/cli.mjs rpc har.export '{"tabId":1,"scrubSecrets":true,"maxBytes":524288}'
node bin/cli.mjs rpc tabs.handoffHuman '{"tabId":1,"reason":"Complete login"}'

# Record, auto-mine, run (zero-LLM + self-heal / dry-run), resume, and roll back compiled routines:
node bin/cli.mjs rpc routines.recordStart '{"id":"ops-check","name":"Ops Check","tabId":1,"cookieStoreId":"firefox-container-1"}'
node bin/cli.mjs rpc routines.recordStop '{"autoSave":true}'
node bin/cli.mjs rpc routines.suggest '{"minOccurrences":2}'
node bin/cli.mjs rpc routines.run '{"routineId":"replay-failed-webhooks","tabId":1,"args":{"status":"failed"},"dryRunHeals":true,"pauseForHeal":true}'
node bin/cli.mjs rpc routines.resume '{"runId":"rrun-...","healRef":"@e4","expectedSnapshotVersion":2}'
node bin/cli.mjs rpc routines.rollback '{"routineId":"replay-failed-webhooks","version":1}'
```

## Architecture

```mermaid
flowchart LR
    Agents["External Agents (MCP / CLI)"] <--> IPC["Hardened IPC Broker (Named Pipe / 0600 Unix Socket + Auth)"]
    Sidebar["In-Browser Agent Sidebar"] <--> BG
    IPC <-->|4-byte LE Framing (Direct Subprocess.sys.mjs or Native Messaging)| BG["Privileged Add-on (addon/background.js)"]
    BG --> Exp["Gecko ExtensionAPI (Services.prefs · AddonManager · resource:// actors)"]
    BG --> Native["WebExtensions (contextualIdentities · cookies · webRequest)"]
    BG <--> Actors["JSWindowActorParent / Child (WeakRef @eN · Readability)"]
    Native --> HAR["Bounded HAR 1.2 Ring Buffer (Paginated < 900 KiB)"]
```

### Protocol Method Namespaces (51 Methods)

| Namespace | Methods | Default Policy |
| --- | --- | --- |
| `system.*` | `health`, `memoryStats`, `hibernateIdleTabs` | Enabled |
| `tabs.*` | `list`, `open`, `openBackgroundWindow`, `close`, `navigate`, `handoffHuman` | Enabled |
| `page.*` | `read`, `snapshot`, `peekSnapshot`, `diff`, `rawHtml`, `act`, `waitFor` | Enabled (passwords redacted) |
| `containers.*` | `list`, `create`, `remove` | Enabled |
| `har.*` | `configure`, `export` (paginated), `clear`, `stats` | Enabled |
| `agent.*` | `run`, `status`, `cancel` | Enabled |
| `routines.*` | `recordStart`, `recordStop`, `suggest` (auto pattern miner), `list`, `get`, `save`, `delete`, `run` (zero-LLM + 3-tier self-heal), `resume`, `rollback`, `siteMemory` | Enabled (inherits container & action policy) |
| `prefs.*` / `addons.*` / `cookies.*` | `prefs.get`/`list`/`snapshot` & `addons.list` read-only by default; `prefs.set`/`restore`, `addons.install`/`setEnabled`/`uninstall`, and `cookies.list`/`set`/`remove`/`exportJar`/`importJar` require explicit `--allow-privileged` | Least-privilege opt-in |

## Compiled Routines & Self-Healing

Instead of burning 10–30 LLM turns re-discovering the same website layout on every recurring visit, Gecko Agent-Native records and distills repeated agent flows into **zero-LLM procedural routines** with **3-tier self-healing**:

- **Passive Pattern Mining (`routines.suggest`):** Observes agent actions inside a bounded trace ring partitioned per `(cookieStoreId, tabId)` (scrubbing password values, printable keys on password inputs, and sensitive URL query params), spots workflows repeated across 2+ runs on the same generalized URL pattern (e.g. `/orders/*`), and auto-parameterizes varying inputs (`valueParam`).
- **Explicit Recording (`routines.recordStart` / `recordStop`):** Turn any one-off browser run into a portable, parameterized routine backed by multi-signal semantic anchors (`role`, label tokens, `name`, `hrefPath`, heading context, and neighboring controls) rather than brittle CSS selectors or positional `@eN` indexes.
- **3-Tier Self-Healing (`routines.run`):**
  1. **Tier 0 (Exact Semantic Match — 0 LLM tokens):** Immediate replay when the semantic anchor has identifying evidence (label, `name`, or `hrefPath`) and matches a single actionable control on the bound origin/URL pattern.
  2. **Tier 1 (Deterministic Heuristic Self-Healing — 0 LLM tokens):** Scores actionable controls across strict role family (never matching across password boundaries or mismatched input types), `name`, label token similarity, `hrefPath`, and neighborhood context—guarded by a minimum confidence threshold (`0.68`), an ambiguity margin (`>= 0.12` gap over runner-up), and a lexical destructive-action guard (refuses silent healing onto delete/payment/transfer buttons unless strict boolean `allowHealDestructive: true`; note that non-English or custom button labels should still be paired with `dryRunHeals: true` or explicit `postCondition` assertions).
  3. **Tier 2 (Single-Step Agent Repair — In-Process JS or Interactive MCP/CLI):** Supports both an in-process pluggable `healer` callback (in `FloorpNativeRuntime` / `LiveNativeMessagingBridge`) **and** interactive MCP/CLI repair via `pauseForHeal: true`, which returns `status: "awaiting_heal"` with the compact `@eN` snapshot so an external agent can reply with `routines.resume({ runId, healRef })`. Tier-2 targets pass the exact same role-family, control-type, password-boundary, origin-binding, and destructive guards as Tier 1.
- **Transactional Verified Auto-Patching & Rollback:** Self-heal anchor updates accumulate in memory during a run and commit atomically as a single versioned revision (checked against the run's starting version and step IDs; capped at 10 revisions/routine) **only after the entire routine succeeds** and passes all `assert`/`postCondition` steps. Pass `dryRunHeals: true` to test healing without modifying stored versions, or call `routines.rollback` anytime.
- **Resumable Checkpoints, Site Memory & Explicit Persistence:** Paused human-gate and `awaiting_heal` checkpoints (capped at 32 active runs, 15-minute TTL) pin the exact routine version so mid-pause edits never execute stale steps. `BoundedSiteMemory` caches container-scoped per-origin preferred views, known gate paths, and live store-linked routines (64-origin LRU). Zero implicit disk writes occur by default; pass `--routines-file <path>` on `serve`, `daemon`, `native-host`, or `mcp` to persist routines explicitly using an exclusive lockfile, generation conflict checks, and `0o600` atomic temp-file writes.

## Browser Compatibility & Prior Art

| Target Browser | Unsigned `experiment_apis` Support | Notes |
| --- | --- | --- |
| **Floorp 12.15–12.21+ (Gecko 152–161+)** | **Live-verified** (`MOZ_REQUIRE_SIGNING=false`, `extensions.experiments.enabled=true` by default) | Full zero-registry `cli.mjs launch` + Fission `webIsolated` container actors (`safeForUntrustedWebProcess: true`), workspaces/sidebar |
| **Firefox Unbranded ESR (128+)** | Supported via `user.js` (`extensions.experiments.enabled`, `xpinstall.signatures.required=false`) | Recommended lean upstream base for long-running background server deployments |
| **Firefox Developer Edition / Nightly** | Supported via `user.js` | Good for rapid development; faster ABI churn than ESR |
| **Zen Browser / LibreWolf** | Same Gecko APIs; release builds enforce signing and may use fork-specific Native Messaging host directories | Verify fork Native Messaging path before attaching |

| Tool | Control Protocol | Strengths | Gecko Containers, Prefs & Extensions | Trade-offs / Licensing |
| --- | --- | --- | --- | --- |
| **Gecko Agent-Native** | Privileged Gecko `ExtensionAPI` + `JSWindowActor` + Direct `Subprocess` / Native Messaging | Native containers, bounded HAR, password redaction, compiled self-healing routines, zero CDP | Yes | Requires Floorp or Firefox Unbranded ESR / Dev / Nightly (`experiment_apis`); fully open & modifiable |
| `vercel-labs/agent-browser` | Rust daemon + CDP (Chromium) | Zero-setup install, fast Rust CLI, mature `@eN` ARIA snapshots | No (Chromium only) | Open source; relies on CDP |
| **CloakHQ / CloakBrowser** | Patched Chromium binary + Playwright / Puppeteer / CDP (`cloakserve`) | Drop-in Playwright stealth binary with C++ fingerprint patches | No (Chromium / CDP) | Wrapper is MIT, but patched binary is closed-source & non-redistributable (`BINARY-LICENSE.md`) with per-launch license key |
| **Stagehand / Playwright** | CDP / WebDriver BiDi | Cross-browser CI maturity, zero signing friction, broad ecosystem | Partial (no `Services.prefs` or `AddonManager`) | Open source; no native Gecko container/pref/add-on APIs |
| **Lightpanda** | Zig headless engine (CDP/BiDi) | Lowest RAM and fastest headless scraping speed | No (headless only, no extensions) | Open source; headless-only custom engine |
| **Floorp `os-api` / `Floorp-OS-Plugin`** | Local Floorp plugin HTTP API | Works on release Floorp without disabling extension signatures | Partial (tabs & basic `/text` Markdown) | Narrower surface (no HAR streaming, containers, or full prefs/add-ons) |

## Live Floorp 12.21.3 (Gecko 161.0) Real-World Verification

Verified end-to-end against the real installed **`Floorp 12.21.3@161.0` (Gecko `161.0`)** binary via `node --test tests/e2e/real-floorp.test.mjs` (isolated headless profile, zero DevTools/CDP, zero Windows Registry edits, **18.0–20.9 s** total wall-clock time; confirmed via live `Services.appinfo` product/version + per-launch `launchNonce` + separate-process authenticated `cli.mjs rpc`):

- **Live Public HTTPS & Real Streaming HAR:** Loaded `https://en.wikipedia.org/wiki/Mozilla_Firefox` (following real 301 redirect inside container `firefox-container-1`) and `https://news.ycombinator.com/`. Extracted compact Markdown (`11,999` chars vs `131,072`-char capped `page.rawHtml`, `>= 90.8%` reduction vs cap), `150` Wikipedia / `120` HN `@eN` interactive controls + headings, incremental `page.diff`, `23–30` live Wikipedia HTTPS entries, and deterministic response-body capture (`spaStreamFilterCaptured: true`) via Gecko `webRequest.filterResponseData` (`StreamFilter`) under the transport byte cap.
- **Complex SPA, Shadow DOM, Real Pixel Occlusion & Focus Security:** Verified HTML `<label for>` resolution, `<input type="password">` redaction, real `document.elementFromPoint` modal occlusion (`ELEMENT_OBSCURED`), open Shadow DOM piercing (controls inside Web Components are actionable, not falsely obscured by their shadow host), async Shadow DOM `MutationObserver` wait (`page.waitFor`), same-document `history.pushState` URL wakeups, and synchronous `onfocus` type-flip / `pushState` hijack / `onchange` mutation defenses in background tabs.
- **Container Isolation, Live Self-Healing Routines & Privileged APIs:** Proved real Multi-Account Container `HttpOnly` cookie isolation (`firefox-container-1` vs `firefox-container-2`), live end-to-end record -> mutated DOM -> Tier-1 zero-LLM self-heal -> auto-patch -> Tier-0 -> Tier-2 `pauseForHeal`/`resume` -> human-gate pause/resume, `Services.prefs` set/snapshot/restore with `extensions.agentNative.*` write protection and `directHostConfig` redaction, and `AddonManager` temporary `.xpi` install/disable/uninstall plus live `outside operator-configured allowedAddonDirs` refusal on an existing out-of-root `.xpi`.
- **Live Gecko 25-Cycle Soak Telemetry:** Across repeated full runs (18.0–20.9 s each), real `nsIMemoryReporterManager.residentFast` settled around ~532–550 MiB after 25 live tab lifecycles (`550.4 -> 549.9`, `559.4 -> 540.4`, `521.9 -> 532.4`, `631.0 -> 543.9 MiB`), with `0` lingering `@eN` refs, `0` leaked tabs, and HAR ring buffer bounded at `54.8–91.5 KiB` (`< 256 KiB` cap, `120–134` entries evicted).

## Offline Simulator & Token-Reduction Benchmark (Node.js Harness)

Measured across three fresh permission-scoped runs (`node --permission --allow-fs-read=. benchmark.mjs`) on Windows x64 / Node.js v24.19.0 running **2,000** open -> read -> `@eN` snapshot -> diff -> navigate -> HAR -> close cycles against the **in-process Node.js simulator** with synthetic script/style-padded HTML and a heuristic BPE-like token estimator (512 KiB / 200-entry HAR ceiling):

| Run | Sim Cycles/s | Read Reduction (est) | `@eN` Act Reduction (est) | Turn Diff vs `@eN` | HAR Bytes / Cap | Refs After Teardown | Steady Heap Drift |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 4,532.4 | 95.44% | 92.06% | 75.59% | 128.2 / 512 KiB | 0 | -2.54 MiB |
| 2 | 4,612.0 | 95.44% | 92.06% | 75.59% | 128.2 / 512 KiB | 0 | +2.97 MiB |
| 3 | 4,534.3 | 95.44% | 92.06% | 75.59% | 128.2 / 512 KiB | 0 | +2.94 MiB |

Peak Node RSS stayed ~116–124 MiB across the 3 permission-scoped runs, and a separate 6,000-cycle GC soak measured `-0.01 MiB` steady heap drift (`5.44 -> 5.43 MiB`).

## Security & Trade-offs

- **Least-privilege by default:** `native-host`, `daemon`, and `mcp` default to read/act/tabs/containers/HAR + read-only prefs/add-ons. Enabling `prefs.set`, `addons.install`, or `cookies.*` requires explicit `--allow-privileged`, and `addons.install` additionally denies all paths unless the operator sets `extensions.agentNative.allowedAddonDirs` (blocking UNC/SMB paths, traversal, and symlinks).
- **Hardened local surfaces:** The HTTP workbench enforces loopback `Host` validation, `Origin` verification, CSP `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, and a per-boot `X-Agent-Token` on every `/api/*` endpoint (`GET` and `POST`). On Unix, IPC sockets require an owner-private `0o700` directory with `0o600` socket permissions, serialized bind locking, and ambiguous-probe refusal. On Windows, because POSIX `0o700`/`0o600` file modes do not apply to Named Pipes, pass `--token` (or set `FLOORP_AGENT_TOKEN`) when binding a Windows Named Pipe.
- **No anti-bot or CAPTCHA bypass:** When a page presents a login or human verification gate, `humanGate.detected` triggers `tabs.handoffHuman` to surface that tab to a visible window for manual completion.
- **Why privileged Experiment APIs instead of WebDriver BiDi:** Standard W3C WebDriver BiDi avoids signature setup and works across browsers, but does not expose Firefox Multi-Account Containers (`contextualIdentities`), arbitrary `Services.prefs` snapshot/restore, `AddonManager` lifecycle, or an embedded in-browser sidebar runner.
- **HAR body capture caveats:** `webRequest.filterResponseData` captures textual HTTP response bodies up to `maxBodyBytesPerEntry` and disconnects immediately upon hitting the byte cap (skipping binary/3xx responses); it does not capture service-worker internals or socket-level DNS/TLS sub-timings available in DevTools.
