# Renderer API contract (`window.tracker`)

The preload script (`src/preload/preload.js`) exposes `window.tracker`.
Every method returns a Promise. The renderer never talks to the helper directly.

Constants (categories, severities, retention choices, default settings) are in
`src/shared/constants.js`, loaded in the page as `window.TrackerConstants`.

## Data shapes

```ts
type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

type Category =
  | 'hardware_id' | 'security_posture' | 'permission' | 'camera_mic'
  | 'peripherals' | 'process_snooping' | 'sensitive_files' | 'persistence'
  | 'network' | 'port_scan' | 'storage' | 'injection' | 'plaintext' | 'system';

interface TrackerEvent {
  id: string;            // unique
  ts: number;            // ms epoch of first occurrence
  lastTs: number;        // ms epoch of latest repeat
  count: number;         // repeats merged into this event (>= 1)
  appId: string;         // bundle id, or executable path when no bundle
  appName: string;
  appPath: string | null;
  pid: number | null;
  category: Category;
  severity: Severity;
  title: string;         // one line, plain English, e.g. "Read hardware serial number"
  detail: string;        // extra context, e.g. "ioreg -rd1 -c IOPlatformExpertDevice"
  novel: boolean;        // first time this app did this after its learning period ("unusual")
  source: 'es' | 'tcc' | 'sensor' | 'net' | 'traffic' | 'deep' | 'system';
  data?: Record<string, unknown>; // optional structured extras (host, port, path, service…)
}

interface AppSummary {
  appId: string;
  appName: string;
  appPath: string | null;
  isApple: boolean;
  firstSeen: number;        // ms epoch
  lastSeen: number;         // ms epoch
  learning: boolean;        // still inside learning period
  counts: Record<Severity, number>;        // events in the requested window
  categories: Partial<Record<Category, number>>;
  topSeverity: Severity | null;
  novelCount: number;
  lastEvent: TrackerEvent | null;
  bytesOut: number;         // in the requested window
  bytesIn: number;
  retentionDays: number;    // effective retention for this app
  deepMode: boolean;        // deep (Frida) mode attached right now
}

interface Status {
  helperConnected: boolean;
  helperMode: 'daemon' | 'session' | 'none';
  collectors: Record<'es' | 'tcc' | 'sensor' | 'net' | 'traffic' | 'deep',
    { state: 'running' | 'stopped' | 'error' | 'unavailable'; message?: string }>;
  needsFullDiskAccess: boolean;
  fullDiskAccessPath: string | null; // the app the user must add in Full Disk Access
  eventsToday: number;
  dataDir: string | null;
  version: string;
}

interface TrafficPoint { ts: number; bytesIn: number; bytesOut: number } // 1 minute buckets

type Settings = typeof TrackerConstants.DEFAULT_SETTINGS;
```

## Methods

| Method | Returns | Notes |
|---|---|---|
| `getStatus()` | `Status` | Works even when the helper is down (`helperConnected: false`). |
| `listApps({ windowDays })` | `AppSummary[]` | Sorted by top severity, then lastSeen. `windowDays` = 1, 3, 7 or 14. With `hideAppleApps`, Apple apps are listed only if they did something high or critical. |
| `getAppEvents({ appId, sinceTs?, untilTs?, categories?, minSeverity?, limit? })` | `TrackerEvent[]` | Newest first. Default limit 500. |
| `getRecentEvents({ limit? })` | `TrackerEvent[]` | Across all apps, newest first. |
| `getTraffic({ appId, sinceTs })` | `TrafficPoint[]` | |
| `getSettings()` | `Settings` | |
| `setSettings(patch)` | `Settings` | Partial update, returns the merged settings. |
| `setAppRetention({ appId, days })` | `Settings` | `days: null` resets to the global value. |
| `ignoreApp({ appId, ignored })` | `Settings` | |
| `clearApp({ appId })` | `{ ok: true }` | Deletes all stored events, traffic and the learned baseline for that app (ignores filters). |
| `exportApp({ appId, format })` | `{ path }` | `format: 'json' \| 'csv'`. Exports everything retained for the app (ignores filters). Saved to ~/Downloads and revealed in Finder. |
| `deepStart({ appId })` | `{ ok, message? }` | Attach Frida hooks to the app's running processes. |
| `deepStop({ appId })` | `{ ok }` | |
| `startHelperSession()` | `{ ok, message? }` | Starts the helper as root until reboot (admin prompt). |
| `installHelper()` | `{ ok, message? }` | Installs the background LaunchDaemon (admin prompt). |
| `uninstallHelper()` | `{ ok, message? }` | |
| `openFullDiskAccessSettings()` | `void` | Opens System Settings → Privacy → Full Disk Access. |
| `revealInFinder(path)` | `void` | |

## Push subscriptions

Each returns an unsubscribe function.

| Subscription | Payload | When |
|---|---|---|
| `onEvent(cb)` | `TrackerEvent` | A new event was recorded. |
| `onEventUpdate(cb)` | `{ id, appId, count, lastTs }` | An existing event repeated. |
| `onStatus(cb)` | `Status` | Helper connected/disconnected or a collector changed state. |
