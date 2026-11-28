/**
 * Generates exact Native Messaging host manifests, Windows Registry registration snippets,
 * and Floorp / Firefox Unbranded ESR profile user.js flags required to attach `addon/`.
 * Never mutates host registry or live browser profiles implicitly; optional `stageInstallFiles`
 * writes reviewable files (including a Node-path-pinned launcher) into a caller-specified directory.
 */

import { chmodSync, mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';

function escapeRegString(value) {
  if (/[\r\n\0]/.test(value)) {
    throw new Error('Registry path must not contain CR, LF, or null bytes');
  }
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

export function buildInstallPlan(repoRoot, options = {}) {
  const root = path.resolve(repoRoot);
  const stagedDir = options.stagedDir ? path.resolve(options.stagedDir) : null;
  const launcherPath = stagedDir
    ? path.join(stagedDir, process.platform === 'win32' ? 'native-host.cmd' : 'native-host.sh')
    : path.join(root, 'bin', process.platform === 'win32' ? 'native-host.cmd' : 'native-host.sh');

  const manifestFile = stagedDir
    ? path.join(stagedDir, 'floorp_agent_native.json')
    : path.join(root, 'staged-floorp-host', 'floorp_agent_native.json');

  const nativeManifest = {
    name: 'floorp_agent_native',
    description: 'Gecko Agent-Native local IPC & MCP bridge for Floorp and Firefox ESR (zero DevTools / zero CDP)',
    path: launcherPath,
    type: 'stdio',
    allowed_extensions: ['agent-native@floorp.local'],
  };

  const windowsRegSnippet = [
    'Windows Registry Editor Version 5.00',
    '',
    '[HKEY_CURRENT_USER\\Software\\Mozilla\\NativeMessagingHosts\\floorp_agent_native]',
    `@="${escapeRegString(manifestFile)}"`,
    '',
  ].join('\r\n');

  const userJsSnippet = [
    '// Dedicated duplicated profile ONLY — never apply to your primary daily-driver profile!',
    '// Required for unsigned WebExtension Experiment APIs on Unbranded ESR / Dev Edition / Nightly:',
    'user_pref("extensions.experiments.enabled", true);',
    'user_pref("xpinstall.signatures.required", false);',
    'user_pref("privacy.userContext.enabled", true);',
    'user_pref("browser.tabs.unloadOnLowMemory", true);',
    '// Optional: set semicolon-separated trusted local dirs ONLY if you want programmatic addons.install:',
    '// user_pref("extensions.agentNative.allowedAddonDirs", "C:\\\\path\\\\to\\\\trusted-addons");',
  ].join('\n');

  const compatibilityMatrix = [
    { browser: 'Firefox Unbranded ESR (128+)', signingSupport: 'Supported via user.js (recommended for lean background sessions)', nativeMessagingHostDir: 'Windows HKCU Mozilla / Linux ~/.mozilla/native-messaging-hosts / macOS ~/Library/Application Support/Mozilla/NativeMessagingHosts' },
    { browser: 'Firefox Developer Edition / Nightly', signingSupport: 'Supported via user.js (extensions.experiments.enabled + xpinstall.signatures.required=false)', nativeMessagingHostDir: 'Standard Mozilla NativeMessagingHosts path' },
    { browser: 'Floorp (ESR-based)', signingSupport: 'Temporary load via about:debugging works; permanent unsigned experiment requires Floorp dev/unbranded build or enterprise policy', nativeMessagingHostDir: 'Standard Mozilla NativeMessagingHosts path' },
    { browser: 'Zen Browser / LibreWolf', signingSupport: 'Same Gecko APIs, but release builds lock unsigned experiments and LibreWolf/Zen may read fork-specific NativeMessagingHosts directories', nativeMessagingHostDir: 'Check fork-specific NativeMessagingHosts directory' },
  ];

  return {
    compatibilityMatrix,
    addonDirectory: path.join(root, 'addon'),
    manifestFile,
    nativeManifest,
    windowsRegSnippet,
    userJsSnippet,
    steps: [
      '1. Duplicate your Firefox Unbranded ESR or Floorp profile folder first (never attach privileged experiments to your primary daily-driver profile).',
      '2. Run `node bin/cli.mjs install-plan --write-dir ./staged-floorp-host` to generate a Node-path-pinned launcher, manifest, user.js, and register-windows.reg.',
      '3. Copy user.js into the duplicated profile directory.',
      '4. Register floorp_agent_native.json: Windows -> import register-windows.reg (HKCU\\Software\\Mozilla\\NativeMessagingHosts\\floorp_agent_native); Linux -> ~/.mozilla/native-messaging-hosts/floorp_agent_native.json; macOS -> ~/Library/Application Support/Mozilla/NativeMessagingHosts/floorp_agent_native.json.',
      '5. Load addon/manifest.json via about:debugging (Temporary Add-on) or install in an unbranded/enterprise build, then verify with `node bin/cli.mjs doctor`.',
    ],
  };
}

export function stageInstallFiles(repoRoot, targetDir) {
  const root = path.resolve(repoRoot);
  const outDir = path.resolve(targetDir);
  mkdirSync(outDir, { recursive: true });
  const plan = buildInstallPlan(root, { stagedDir: outDir });
  const cliPath = path.join(root, 'bin', 'cli.mjs');

  const stagedManifest = path.join(outDir, 'floorp_agent_native.json');
  const stagedReg = path.join(outDir, 'register-windows.reg');
  const stagedUserJs = path.join(outDir, 'user.js');

  const files = [stagedManifest, stagedReg, stagedUserJs];

  if (process.platform === 'win32') {
    const cmdPath = path.join(outDir, 'native-host.cmd');
    const cmdBody = `@echo off\r\nsetlocal\r\n"${process.execPath}" "${cliPath}" native-host %*\r\n`;
    writeFileSync(cmdPath, cmdBody, 'utf8');
    files.push(cmdPath);
  } else {
    const shPath = path.join(outDir, 'native-host.sh');
    const escapedNode = process.execPath.replace(/'/g, "'\\''");
    const escapedCli = cliPath.replace(/'/g, "'\\''");
    const shBody = `#!/usr/bin/env sh\nexec '${escapedNode}' '${escapedCli}' native-host "$@"\n`;
    writeFileSync(shPath, shBody, 'utf8');
    try { chmodSync(shPath, 0o755); } catch {}
    files.push(shPath);
  }

  writeFileSync(stagedManifest, `${JSON.stringify(plan.nativeManifest, null, 2)}\n`, 'utf8');
  writeFileSync(stagedReg, plan.windowsRegSnippet, 'utf8');
  writeFileSync(stagedUserJs, `${plan.userJsSnippet}\n`, 'utf8');
  return { outDir, files };
}
