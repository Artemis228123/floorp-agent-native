# Architecture & Gecko-Universal Attachment Guide

## Why Gecko-Native (Floorp + Firefox ESR) Instead of CDP/DevTools

Most browser automation stacks (`vercel/agent-browser`, Playwright, Browser-Use, Stagehand) attach via Chrome DevTools Protocol (CDP) or WebDriver. That works for scripted Chromium runs, but lacks native Firefox Multi-Account Containers, full preference control, programmatic extension lifecycle, and zero-DevTools HAR capture.

This project uses standard **Mozilla Gecko internals** (`ExtensionAPI`, `JSWindowActorParent`/`JSWindowActorChild`, `Services.prefs`, `AddonManager`, `browser.contextualIdentities`, `browser.cookies`, `webRequest`, and Native Messaging). Because these are Gecko-standard interfaces, the same add-on and host bridge run on:

- **Floorp** (Firefox ESR base)
- **Firefox Unbranded ESR** (recommended for leanest long-running background sessions)
- **Firefox Developer Edition / Nightly**
- **Zen Browser** and **LibreWolf**

## Zero-Memory-Leak Invariants

1. **Bounded HAR 1.2 Ring Buffer (`har-buffer/ring-buffer.mjs` & `addon/background.js`):**
   Every captured entry has a per-body byte ceiling (`maxBodyBytesPerEntry`), and the ring enforces both `maxEntries` and `maxTotalBytes`. Oldest entries are evicted before memory exceeds the ceiling. The `webRequest` inflight map also caps and cleans up on both `onCompleted` and `onErrorOccurred`.
2. **Ephemeral `WeakMap` DOM Ref Registry (`addon/actors/AgentNativeChild.sys.mjs` & `snapshot-engine/aria-tree.mjs`):**
   `@eN` refs map to DOM nodes inside the content process and are cleared on every `pagehide`, `didDestroy`, and re-snapshot. Detached DOM nodes cannot be pinned across navigations.
3. **Explicit Listener & Socket Hygiene (`host/ipc-server.mjs`, `addon/experiment/api.js`):**
   `ExtensionAPI.onShutdown()` unregisters `AgentNative` window actors cleanly. The Named Pipe / Unix socket daemon tracks active sockets in a `Set`, enforces `MAX_IPC_LINE_BYTES`, and tears down listeners on `close`/`error`.
4. **Idle Background Tab Hibernation:**
   Background agent tabs beyond `maxActiveTabs` (or older than `idleDiscardMs`) are discarded via Gecko's `gBrowser.discardBrowser(nativeTab)`, dropping cached snapshots and WeakMap refs.

## Human-in-the-Loop Gate Handoff

This project intentionally does **not** attempt CAPTCHA solving, anti-bot evasion, or fingerprint spoofing. When `AgentNativeChild` or `snapshot-engine` detects an authentication wall or human verification gate, it flags `humanGate.detected = true` and `tabs.handoffHuman` surfaces that tab into a visible interactive window for the user.

## Attaching to a Duplicated Floorp or Firefox ESR Profile

Run `node bin/cli.mjs install-plan` to inspect the exact Native Messaging manifest, Windows registry key (`HKCU\Software\Mozilla\NativeMessagingHosts\floorp_agent_native`), and `user.js` preferences before touching any live profile.
