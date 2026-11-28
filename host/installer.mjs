/**
 * Generates exact Native Messaging host manifests, Windows Registry registration snippets,
 * and Floorp profile user.js flags required to attach `addon/` to a live Floorp instance.
 * Never mutates host registry or live browser profiles implicitly — prints a reviewable plan.
 */

import path from 'node:path';

export function buildInstallPlan(repoRoot) {
  const root = path.resolve(repoRoot);
  const launcherPath = process.platform === 'win32'
    ? path.join(root, 'bin', 'native-host.cmd')
    : path.join(root, 'bin', 'cli.mjs');

  const nativeManifest = {
    name: 'floorp_agent_native',
    description: 'Floorp Agent-Native local IPC & MCP bridge (zero DevTools / zero CDP)',
    path: launcherPath,
    type: 'stdio',
    allowed_extensions: ['agent-native@floorp.local'],
  };

  const manifestFile = path.join(root, 'host', 'floorp_agent_native.json');
  const windowsRegSnippet = [
    'Windows Registry Editor Version 5.00',
    '',
    '[HKEY_CURRENT_USER\\Software\\Mozilla\\NativeMessagingHosts\\floorp_agent_native]',
    `@="${manifestFile.replace(/\\/g, '\\\\')}"`,
  ].join('\n');

  const userJsSnippet = [
    '// Floorp / Firefox Developer or ESR profile flags for privileged Experiment APIs',
    'user_pref("extensions.experiments.enabled", true);',
    'user_pref("xpinstall.signatures.required", false);',
    'user_pref("privacy.userContext.enabled", true);',
    'user_pref("browser.tabs.unloadOnLowMemory", true);',
  ].join('\n');

  return {
    addonDirectory: path.join(root, 'addon'),
    manifestFile,
    nativeManifest,
    windowsRegSnippet,
    userJsSnippet,
    steps: [
      '1. Duplicate your Floorp profile folder first so your daily browsing profile stays untouched.',
      '2. Add the user_pref lines above to <duplicated-profile>/user.js.',
      '3. Register host/floorp_agent_native.json under HKCU\\Software\\Mozilla\\NativeMessagingHosts\\floorp_agent_native (Windows) or ~/.mozilla/native-messaging-hosts/ (Linux/macOS).',
      '4. Load addon/manifest.json via about:debugging (Temporary Add-on) or install it as a signed/enterprise system add-on.',
    ],
  };
}
