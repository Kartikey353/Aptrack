/*
 * Shared constants used by the helper, the Electron main process and the renderer.
 * Works as a CommonJS module (helper/main) and as a plain <script> (renderer),
 * where it is exposed as `window.TrackerConstants`.
 */
(function (root, factory) {
  const value = factory();
  if (typeof module === 'object' && module.exports) module.exports = value;
  else root.TrackerConstants = value;
})(typeof self !== 'undefined' ? self : this, function () {
  const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];

  const SEVERITY_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

  const CATEGORIES = {
    hardware_id: { label: 'Hardware identity', icon: '🖥️' },
    security_posture: { label: 'Security checks', icon: '🔐' },
    permission: { label: 'Permissions', icon: '🛂' },
    camera_mic: { label: 'Camera / mic / location', icon: '📷' },
    peripherals: { label: 'Peripherals', icon: '⌨️' },
    process_snooping: { label: 'Process snooping', icon: '👀' },
    sensitive_files: { label: 'Sensitive files', icon: '📁' },
    persistence: { label: 'Persistence', icon: '♻️' },
    network: { label: 'Network', icon: '🌐' },
    port_scan: { label: 'Port scanning', icon: '📡' },
    storage: { label: 'Data storage', icon: '💾' },
    injection: { label: 'Code injection', icon: '💉' },
    plaintext: { label: 'Outgoing data (deep mode)', icon: '📤' },
    system: { label: 'System', icon: '⚙️' },
  };

  const RETENTION_CHOICES = [1, 3, 7, 14];

  const DEFAULT_SETTINGS = {
    retentionDays: 7, // global retention (days)
    perAppRetention: {}, // { [appId]: days }
    learningDays: 3, // days an app is observed before new behaviour counts as "unusual"
    hideAppleApps: true, // hide Apple platform binaries from the app list
    notifyMinSeverity: 'high', // native notification threshold
    notifyNovelMinSeverity: 'medium', // threshold for first-time ("unusual") behaviour
    largeUploadMB: 25, // bytes_out per minute that counts as a large upload
    ignoredApps: [], // appIds whose events are dropped
    fridaPython: '', // optional path to python3 with the `frida` module (deep mode)
  };

  return { SEVERITIES, SEVERITY_RANK, CATEGORIES, RETENTION_CHOICES, DEFAULT_SETTINGS };
});
