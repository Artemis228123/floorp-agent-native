# Gecko Agent-Native (Floorp & Firefox ESR)

Control Floorp and Firefox ESR directly from AI agents without DevTools or Chrome DevTools Protocol (CDP). It pairs a privileged Gecko Experiment add-on and per-tab `JSWindowActor` bridge with a token-compact page reader, a bounded HAR 1.2 ring buffer, an embedded agent sidebar, and a local Named Pipe / MCP host daemon.

![Gecko Agent-Native desktop workbench](docs/images/desktop.png)

<details>
<summary>Mobile layout (390×844)</summary>

![Gecko Agent-Native mobile layout](docs/images/mobile.png)

</details>

## Quickstart

Requires Node.js v24 with zero npm packages to install.

```sh
node --test tests/unit/*.test.mjs tests/integration/*.test.mjs
node --permission --allow-fs-read=. benchmark.mjs
node bin/cli.mjs serve --port 4399
```

Open `http://127.0.0.1:4399` to compare Raw HTML vs Readability Markdown, `@eN` ARIA trees, and incremental turn diffs, inspect Firefox containers/cookies/prefs/add-ons and bounded HAR memory utilization, or paste your own HTML into the sandbox. Run `node bin/cli.mjs install-plan` to print the Native Messaging manifest, Windows registry key, and `user.js` flags for attaching `addon/` to a duplicated Floorp or Firefox Unbranded ESR profile.

## Architecture

```mermaid
flowchart LR
    Agents["External Agents (MCP / CLI)"] <--> IPC["Warm IPC Daemon (Named Pipe / Socket)"]
    Sidebar["In-Browser Agent Sidebar"] <--> BG
    IPC <-->|4-byte LE Native Messaging| BG["Privileged System Add-on (addon/background.js)"]
    BG --> Exp["Gecko ExtensionAPI (Services.prefs · AddonManager · discardTab)"]
    BG --> Native["WebExtensions (contextualIdentities · cookies · webRequest)"]
    BG <--> Actors["JSWindowActorParent / Child (WeakMap @eN Refs · Readability)"]
    Native --> HAR["Bounded HAR 1.2 Ring Buffer (Hard Byte + Entry Caps)"]
```

## Comparison with Existing Tools

| Project | Control Layer | Firefox Containers & Full Prefs/Add-ons | Token-Compact Views | Memory-Leak Guard |
| --- | --- | --- | --- | --- |
| **Gecko Agent-Native** | Privileged Gecko `ExtensionAPI` + `JSWindowActor` + Native Messaging | Yes (`contextualIdentities`, `cookies`, `Services.prefs`, `AddonManager`) | Readability Markdown + `@eN` ARIA + turn-to-turn diff | Bounded HAR ring, `WeakMap` refs cleared on `pagehide`, tab hibernation |
| `vercel-labs/agent-browser` | Rust daemon + CDP (Chromium) | No (Chromium profiles only) | `@eN` ARIA snapshots | Session lifecycle via daemon |
| Lightpanda | Zig headless engine (CDP/BiDi) | No (headless only, no extensions) | External wrapper | Low baseline RAM |
| Floorp `os-api` / `Floorp-OS-Plugin` | Local Floorp plugin endpoints | Partial (tabs & `/text` Markdown) | Basic Markdown | Not designed as bounded HAR/actor runtime |

## Zero-Leak & Token Benchmark

Measured across three fresh permission-scoped runs (`node --permission --allow-fs-read=. benchmark.mjs`) on Windows x64 / Node.js v24.19.0 executing **2,000** open -> read -> `@eN` snapshot -> turn diff -> navigate -> HAR -> close cycles across isolated containers with a 512 KiB / 200-entry HAR ceiling:

| Run | Cycles/s | Read Token Reduction | `@eN` Act Reduction | Turn Diff vs `@eN` | HAR Bytes / Cap | Refs After Teardown | Steady Heap Drift |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 2,918.9 | 95.44% | 92.06% | 75.59% | 128.2 / 512 KiB | 0 | +0.65 MiB |
| 2 | 3,191.8 | 95.44% | 92.06% | 75.59% | 128.2 / 512 KiB | 0 | +0.68 MiB |
| 3 | 3,064.1 | 95.44% | 92.06% | 75.59% | 128.2 / 512 KiB | 0 | +0.65 MiB |

Peak RSS stayed ~85 MiB across all three runs, 1,800 older HAR records were deterministically evicted under the ceiling, and zero active DOM refs remained after teardown.

## Trade-offs & Limits

- **No anti-bot or CAPTCHA bypass:** When a page presents a login wall or human verification challenge, the content actor flags `humanGate.detected = true` and `tabs.handoffHuman` surfaces that tab to a visible window for manual completion.
- **Privileged Experiment requirements:** Loading unsigned `experiment_apis` in production Gecko requires either **Firefox Unbranded ESR / Developer Edition** or enterprise/system add-on policy configuration on a duplicated Floorp profile (`extensions.experiments.enabled = true`).
- **Offline harness vs live Gecko process:** The automated Node test suite and `benchmark.mjs` exercise the exact 28-method JSON-RPC contract, Native Messaging binary framing, MCP server, token snapshot/diff engine, bounded HAR ring buffer, and static validation of `addon/`. End-to-end execution inside a live Floorp GUI process requires attaching `addon/` to your duplicated Floorp/ESR profile via `node bin/cli.mjs install-plan`.
