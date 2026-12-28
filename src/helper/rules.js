'use strict';
// Rule engine: turns raw observations into plain-English findings.
// Every classifier returns null (ignore) or
//   { category, severity, title, detail, dedupKey, data? }
// dedupKey identifies "the same behaviour" for repeat-merging and for the
// per-app baseline that decides whether something is new ("unusual").

const os = require('os');
const path = require('path');

const HOME_RE = /^\/Users\/[^/]+/;

function shortArgs(args, max = 240) {
  const s = (args || []).map((a) => (/\s/.test(a) ? JSON.stringify(a) : a)).join(' ');
  return s.length > max ? s.slice(0, max) + '…' : s;
}

// ---------------------------------------------------------------------------
// 1. Commands an app runs (Endpoint Security exec events)
// ---------------------------------------------------------------------------

const EXEC_RULES = [
  // Hardware identity
  { bin: 'ioreg', when: /IOPlatformExpertDevice|IOPlatformUUID|IOPlatformSerialNumber|serial/i, category: 'hardware_id', severity: 'high', title: 'Read hardware serial number / UUID', key: 'ioreg-platform' },
  { bin: 'ioreg', when: /IOUSB|IOHID|AppleUSB|-p\s*IOUSB/i, category: 'peripherals', severity: 'medium', title: 'Listed USB / input devices', key: 'ioreg-usb' },
  { bin: 'ioreg', when: /IOMedia|IOBlockStorage|IONVMe|AppleAHCI/i, category: 'hardware_id', severity: 'medium', title: 'Read disk hardware identifiers', key: 'ioreg-disk' },
  { bin: 'ioreg', when: /IOEthernet|IONetworkInterface|IOMACAddress/i, category: 'hardware_id', severity: 'high', title: 'Read network hardware (MAC) address', key: 'ioreg-mac' },
  { bin: 'ioreg', when: /./, category: 'hardware_id', severity: 'medium', title: 'Queried the I/O hardware registry', key: 'ioreg-other' },
  { bin: 'system_profiler', when: /SPUSBDataType|SPBluetoothDataType|SPThunderboltDataType|SPCameraDataType|SPAudioDataType/i, category: 'peripherals', severity: 'medium', title: 'Listed connected devices (USB / Bluetooth / camera)', key: 'sp-devices' },
  { bin: 'system_profiler', when: /SPNetworkDataType|SPAirPortDataType/i, category: 'hardware_id', severity: 'medium', title: 'Read network hardware details', key: 'sp-network' },
  { bin: 'system_profiler', when: /SPSoftwareDataType|SPApplicationsDataType|SPInstallHistoryDataType/i, category: 'process_snooping', severity: 'medium', title: 'Listed installed software', key: 'sp-software' },
  { bin: 'system_profiler', when: /./, category: 'hardware_id', severity: 'high', title: 'Read full hardware profile (serial, model, UUID)', key: 'sp-hardware' },
  { bin: 'sysctl', when: /kern\.uuid|hw\.serial|kern\.hostuuid|machdep\.cpu\.brand|hw\.model/i, category: 'hardware_id', severity: 'medium', title: 'Read hardware / kernel identifiers', key: 'sysctl-ids' },
  { bin: 'sysctl', when: /kern\.proc|kern\.boottime/i, category: 'process_snooping', severity: 'low', title: 'Read process list / boot time via sysctl', key: 'sysctl-proc' },
  { bin: 'diskutil', when: /info|list|apfs/i, category: 'hardware_id', severity: 'medium', title: 'Read disk identifiers', key: 'diskutil' },
  { bin: 'networksetup', when: /getmacaddress|listallhardwareports/i, category: 'hardware_id', severity: 'high', title: 'Read MAC address', key: 'networksetup-mac' },
  { bin: 'ifconfig', when: /ether|en\d|^$/i, category: 'hardware_id', severity: 'medium', title: 'Read network interfaces (MAC address)', key: 'ifconfig' },
  { bin: 'hidutil', when: /list/i, category: 'peripherals', severity: 'medium', title: 'Listed keyboards / mice / input devices', key: 'hidutil' },
  { bin: 'nvram', when: /./, category: 'hardware_id', severity: 'medium', title: 'Read firmware NVRAM variables', key: 'nvram' },
  { bin: 'sw_vers', when: /./, category: 'system', severity: 'info', title: 'Read macOS version', key: 'sw_vers' },
  { bin: 'scutil', when: /--get\s+(ComputerName|LocalHostName|HostName)/i, category: 'hardware_id', severity: 'low', title: 'Read computer name', key: 'scutil-name' },
  { bin: 'scutil', when: /--proxy|--dns|--nwi/i, category: 'network', severity: 'low', title: 'Read network / proxy configuration', key: 'scutil-net' },

  // Security posture
  { bin: 'fdesetup', when: /status|isactive|list|haspersonalrecoverykey/i, category: 'security_posture', severity: 'high', title: 'Checked FileVault disk encryption status', key: 'fdesetup' },
  { bin: 'csrutil', when: /./, category: 'security_posture', severity: 'high', title: 'Checked System Integrity Protection (SIP)', key: 'csrutil' },
  { bin: 'spctl', when: /status|assess/i, category: 'security_posture', severity: 'medium', title: 'Checked Gatekeeper status', key: 'spctl' },
  { bin: 'socketfilterfw', when: /./, category: 'security_posture', severity: 'medium', title: 'Checked application firewall', key: 'socketfilterfw' },
  { bin: 'profiles', when: /status|show|list/i, category: 'security_posture', severity: 'high', title: 'Checked MDM / configuration profiles', key: 'profiles' },
  { bin: 'mdmclient', when: /./, category: 'security_posture', severity: 'high', title: 'Queried MDM enrollment', key: 'mdmclient' },
  { bin: 'tmutil', when: /status|destinationinfo|listbackups/i, category: 'security_posture', severity: 'low', title: 'Checked Time Machine backups', key: 'tmutil' },
  { bin: 'softwareupdate', when: /--list|-l\b|--history/i, category: 'security_posture', severity: 'low', title: 'Checked software update status', key: 'softwareupdate' },
  { bin: 'pmset', when: /-g/i, category: 'system', severity: 'info', title: 'Read power / battery settings', key: 'pmset' },
  { bin: 'kextstat', when: /./, category: 'security_posture', severity: 'medium', title: 'Listed kernel extensions', key: 'kextstat' },
  { bin: 'systemextensionsctl', when: /list/i, category: 'security_posture', severity: 'medium', title: 'Listed system extensions (security tools)', key: 'sysext' },
  { bin: 'tccutil', when: /./, category: 'permission', severity: 'high', title: 'Changed privacy permission database (tccutil)', key: 'tccutil' },

  // Process / user snooping
  { bin: 'ps', when: /./, category: 'process_snooping', severity: 'medium', title: 'Listed your running processes', key: 'ps' },
  { bin: 'pgrep', when: /./, category: 'process_snooping', severity: 'low', title: 'Searched running processes', key: 'pgrep' },
  { bin: 'lsof', when: /./, category: 'process_snooping', severity: 'medium', title: 'Listed open files / network connections', key: 'lsof' },
  { bin: 'launchctl', when: /\blist\b|print/i, category: 'process_snooping', severity: 'low', title: 'Listed background services', key: 'launchctl-list' },
  { bin: 'launchctl', when: /load|bootstrap|enable|submit/i, category: 'persistence', severity: 'high', title: 'Loaded a background service (launchctl)', key: 'launchctl-load' },
  { bin: 'osascript', when: /System Events|keystroke|clipboard|password|display dialog/i, category: 'process_snooping', severity: 'high', title: 'Ran AppleScript that controls other apps / UI', key: 'osascript-control' },
  { bin: 'osascript', when: /./, category: 'process_snooping', severity: 'medium', title: 'Ran AppleScript', key: 'osascript' },
  { bin: 'dscl', when: /./, category: 'process_snooping', severity: 'medium', title: 'Read user account directory', key: 'dscl' },
  { bin: 'dscacheutil', when: /./, category: 'process_snooping', severity: 'low', title: 'Read user / host directory cache', key: 'dscacheutil' },
  { bin: 'last', when: /./, category: 'process_snooping', severity: 'medium', title: 'Read login history', key: 'last' },
  { bin: 'who', when: /./, category: 'process_snooping', severity: 'low', title: 'Listed logged-in users', key: 'who' },
  { bin: 'mdfind', when: /./, category: 'process_snooping', severity: 'low', title: 'Searched your files with Spotlight', key: 'mdfind' },
  { bin: 'pbpaste', when: /./, category: 'sensitive_files', severity: 'high', title: 'Read your clipboard', key: 'pbpaste' },
  { bin: 'screencapture', when: /./, category: 'camera_mic', severity: 'high', title: 'Took a screenshot', key: 'screencapture' },
  { bin: 'security', when: /find-(generic|internet)-password|dump-keychain|find-certificate|export/i, category: 'sensitive_files', severity: 'critical', title: 'Read passwords / secrets from Keychain', key: 'security-keychain' },
  { bin: 'security', when: /./, category: 'sensitive_files', severity: 'medium', title: 'Used the Keychain command line tool', key: 'security' },
  { bin: 'sqlite3', when: /Cookies|History|Login Data|TCC\.db|chat\.db|AddressBook/i, category: 'sensitive_files', severity: 'critical', title: 'Queried a private database (browser / messages / TCC)', key: 'sqlite-private' },

  // Network tools
  { bin: 'nmap', when: /./, category: 'port_scan', severity: 'critical', title: 'Ran the nmap port scanner', key: 'nmap' },
  { bin: 'nc', when: /-z|-v/i, category: 'port_scan', severity: 'high', title: 'Probed ports with netcat', key: 'nc' },
  { bin: 'arp', when: /-a/i, category: 'network', severity: 'medium', title: 'Listed devices on your local network (ARP table)', key: 'arp' },
  { bin: 'netstat', when: /./, category: 'process_snooping', severity: 'low', title: 'Listed network connections', key: 'netstat' },
  { bin: 'dns-sd', when: /-B|-L|-Z/i, category: 'network', severity: 'medium', title: 'Browsed local network services (Bonjour)', key: 'dns-sd' },
  { bin: 'curl', when: /./, category: 'network', severity: 'low', title: 'Ran curl', key: 'curl' },
  { bin: 'wget', when: /./, category: 'network', severity: 'low', title: 'Ran wget', key: 'wget' },

  // Persistence / privilege
  { bin: 'crontab', when: /./, category: 'persistence', severity: 'high', title: 'Edited scheduled tasks (crontab)', key: 'crontab' },
  { bin: 'sudo', when: /./, category: 'system', severity: 'medium', title: 'Ran a command with sudo', key: 'sudo' },
  { bin: 'chflags', when: /hidden/i, category: 'persistence', severity: 'medium', title: 'Hid a file (chflags hidden)', key: 'chflags' },
  { bin: 'xattr', when: /-d\s+com\.apple\.quarantine|-c\b/i, category: 'security_posture', severity: 'high', title: 'Removed the download quarantine flag', key: 'xattr-quarantine' },
  { bin: 'codesign', when: /--remove-signature|-f\b/i, category: 'security_posture', severity: 'medium', title: 'Changed a code signature', key: 'codesign' },
  { bin: 'kextload', when: /./, category: 'persistence', severity: 'critical', title: 'Loaded a kernel extension', key: 'kextload' },
];

const EXEC_BY_BIN = new Map();
for (const r of EXEC_RULES) {
  if (!EXEC_BY_BIN.has(r.bin)) EXEC_BY_BIN.set(r.bin, []);
  EXEC_BY_BIN.get(r.bin).push(r);
}

function classifyExec(targetPath, args) {
  const bin = path.basename(targetPath || '');
  const rules = EXEC_BY_BIN.get(bin);
  if (!rules) return null;
  const argStr = (args || []).slice(1).join(' ');
  for (const r of rules) {
    if (r.when.test(argStr)) {
      return {
        category: r.category,
        severity: r.severity,
        title: r.title,
        detail: shortArgs(args && args.length ? args : [targetPath]),
        dedupKey: `exec:${r.key}`,
        data: { command: targetPath },
      };
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// 2. Files an app touches (open / create / write / rename / unlink)
// ---------------------------------------------------------------------------

// `rel` paths are relative to a home directory; `abs` are absolute.
const FILE_RULES = [
  { rel: '/Library/Keychains/', category: 'sensitive_files', severity: 'critical', title: 'Accessed your Keychain files', key: 'keychain' },
  { abs: '/Library/Keychains/', category: 'sensitive_files', severity: 'critical', title: 'Accessed the system Keychain', key: 'keychain-system' },
  { rel: '/.ssh/', category: 'sensitive_files', severity: 'critical', title: 'Accessed your SSH keys', key: 'ssh' },
  { rel: '/.aws/', category: 'sensitive_files', severity: 'critical', title: 'Accessed AWS credentials', key: 'aws' },
  { rel: '/.gnupg/', category: 'sensitive_files', severity: 'critical', title: 'Accessed GPG keys', key: 'gnupg' },
  { rel: '/.kube/config', category: 'sensitive_files', severity: 'high', title: 'Accessed Kubernetes credentials', key: 'kube' },
  { rel: '/.docker/config.json', category: 'sensitive_files', severity: 'high', title: 'Accessed Docker credentials', key: 'docker' },
  { rel: '/.netrc', category: 'sensitive_files', severity: 'high', title: 'Accessed .netrc credentials', key: 'netrc' },
  { rel: '/.git-credentials', category: 'sensitive_files', severity: 'high', title: 'Accessed git credentials', key: 'git-credentials' },
  { rel: '/.zsh_history', category: 'sensitive_files', severity: 'high', title: 'Read your shell history', key: 'shell-history' },
  { rel: '/.bash_history', category: 'sensitive_files', severity: 'high', title: 'Read your shell history', key: 'shell-history' },
  { rel: '/Library/Application Support/Google/Chrome/', match: /Cookies|Login Data|History|Web Data|Local State/, category: 'sensitive_files', severity: 'critical', title: 'Accessed Chrome cookies / passwords / history', key: 'browser-chrome' },
  { rel: '/Library/Application Support/BraveSoftware/', match: /Cookies|Login Data|History|Web Data|Local State/, category: 'sensitive_files', severity: 'critical', title: 'Accessed Brave cookies / passwords / history', key: 'browser-brave' },
  { rel: '/Library/Application Support/Microsoft Edge/', match: /Cookies|Login Data|History|Web Data|Local State/, category: 'sensitive_files', severity: 'critical', title: 'Accessed Edge cookies / passwords / history', key: 'browser-edge' },
  { rel: '/Library/Application Support/Arc/', match: /Cookies|Login Data|History|Web Data|Local State/, category: 'sensitive_files', severity: 'critical', title: 'Accessed Arc cookies / passwords / history', key: 'browser-arc' },
  { rel: '/Library/Application Support/Firefox/Profiles/', match: /cookies\.sqlite|logins\.json|key4\.db|places\.sqlite/, category: 'sensitive_files', severity: 'critical', title: 'Accessed Firefox cookies / passwords / history', key: 'browser-firefox' },
  { rel: '/Library/Safari/', category: 'sensitive_files', severity: 'critical', title: 'Accessed Safari history / data', key: 'browser-safari' },
  { rel: '/Library/Cookies/', category: 'sensitive_files', severity: 'high', title: 'Accessed system cookie store', key: 'cookies' },
  { rel: '/Library/Messages/', category: 'sensitive_files', severity: 'critical', title: 'Accessed your Messages', key: 'messages' },
  { rel: '/Library/Mail/', category: 'sensitive_files', severity: 'critical', title: 'Accessed your Mail', key: 'mail' },
  { rel: '/Library/Application Support/AddressBook/', category: 'sensitive_files', severity: 'high', title: 'Accessed your Contacts database', key: 'contacts' },
  { rel: '/Library/Calendars/', category: 'sensitive_files', severity: 'high', title: 'Accessed your Calendars', key: 'calendars' },
  { rel: '/Library/Group Containers/group.com.apple.notes/', category: 'sensitive_files', severity: 'high', title: 'Accessed your Notes', key: 'notes' },
  { rel: '/Pictures/Photos Library.photoslibrary/', category: 'sensitive_files', severity: 'high', title: 'Accessed your Photos library', key: 'photos' },
  { rel: '/Library/Application Support/com.apple.TCC/', category: 'permission', severity: 'critical', title: 'Accessed the privacy permission database (TCC)', key: 'tcc-db-user' },
  { abs: '/Library/Application Support/com.apple.TCC/', category: 'permission', severity: 'critical', title: 'Accessed the system privacy permission database (TCC)', key: 'tcc-db-system' },
  { rel: '/Library/LaunchAgents/', write: true, category: 'persistence', severity: 'high', title: 'Installed a startup item (LaunchAgent)', key: 'launchagent-user' },
  { abs: '/Library/LaunchAgents/', write: true, category: 'persistence', severity: 'high', title: 'Installed a system-wide startup item (LaunchAgent)', key: 'launchagent-system' },
  { abs: '/Library/LaunchDaemons/', write: true, category: 'persistence', severity: 'critical', title: 'Installed a root background service (LaunchDaemon)', key: 'launchdaemon' },
  { abs: '/Library/StartupItems/', write: true, category: 'persistence', severity: 'critical', title: 'Installed a legacy startup item', key: 'startupitems' },
  { rel: '/.zshrc', write: true, category: 'persistence', severity: 'high', title: 'Modified your shell startup file', key: 'shellrc' },
  { rel: '/.bash_profile', write: true, category: 'persistence', severity: 'high', title: 'Modified your shell startup file', key: 'shellrc' },
  { rel: '/.zprofile', write: true, category: 'persistence', severity: 'high', title: 'Modified your shell startup file', key: 'shellrc' },
  { abs: '/etc/hosts', write: true, category: 'network', severity: 'high', title: 'Modified /etc/hosts', key: 'etc-hosts' },
  { abs: '/private/etc/hosts', write: true, category: 'network', severity: 'high', title: 'Modified /etc/hosts', key: 'etc-hosts' },
  { abs: '/Library/Preferences/SystemConfiguration/', category: 'hardware_id', severity: 'medium', title: 'Read network / system configuration files', key: 'sysconfig' },
  { abs: '/private/var/db/SystemPolicyConfiguration/', category: 'security_posture', severity: 'high', title: 'Read system security policy database', key: 'syspolicy-db' },
  { abs: '/private/var/db/ConfigurationProfiles/', category: 'security_posture', severity: 'high', title: 'Read MDM configuration profiles', key: 'mdm-profiles' },
  { abs: '/private/var/db/dslocal/', category: 'process_snooping', severity: 'high', title: 'Read local user account database', key: 'dslocal' },
  { abs: '/Library/Application Support/Aptrack/', category: 'system', severity: 'high', title: 'Accessed Aptrack\'s own data', key: 'aptrack-data' },
];

/** Quick substring test used to drop irrelevant file events before JSON parsing. */
const FILE_PREFILTER = [
  'Keychains', '/.ssh/', '/.aws/', '/.gnupg/', '/.kube/', '/.docker/', '.netrc', '.git-credentials',
  '_history', 'Chrome', 'BraveSoftware', 'Microsoft Edge', '/Arc/', 'Firefox', '/Safari/', '/Cookies/',
  '/Messages/', '/Mail/', 'AddressBook', '/Calendars/', 'apple.notes', 'Photos Library', 'com.apple.TCC',
  'LaunchAgents', 'LaunchDaemons', 'StartupItems', '.zshrc', '.bash_profile', '.zprofile', '/etc/hosts',
  'SystemConfiguration', 'SystemPolicyConfiguration', 'ConfigurationProfiles', 'dslocal', 'Aptrack',
  '/Application Support/', '/Caches/',
];

function relHome(p) {
  const m = p.match(HOME_RE);
  return m ? p.slice(m[0].length) : null;
}

function classifyFile(filePath, op, app) {
  if (!filePath) return null;
  const isWrite = op !== 'open';
  const rel = relHome(filePath);
  for (const r of FILE_RULES) {
    if (r.write && !isWrite) continue;
    const hit = r.rel ? rel !== null && rel.startsWith(r.rel) : filePath.startsWith(r.abs);
    if (!hit) continue;
    if (r.match && !r.match.test(filePath)) continue;
    // Apps touching their own data are normal (e.g. Chrome reading Chrome's cookies).
    if (r.key.startsWith('browser-') && ownsPath(app, filePath)) return null;
    if (r.key === 'messages' && app && app.bundleId === 'com.apple.MobileSMS') return null;
    if (r.key === 'mail' && app && app.bundleId === 'com.apple.mail') return null;
    if (r.key === 'browser-safari' && app && app.bundleId === 'com.apple.Safari') return null;
    if (r.key === 'aptrack-data' && app && app.self) return null;
    return {
      category: r.category,
      severity: r.severity,
      title: r.title,
      detail: `${op} ${filePath}`,
      dedupKey: `file:${r.key}`,
      data: { path: filePath, op },
    };
  }
  // App data storage: writes into its own Application Support / Caches folders.
  if (isWrite && rel && (rel.startsWith('/Library/Application Support/') || rel.startsWith('/Library/Caches/'))) {
    const parts = rel.split('/');
    const dir = parts.slice(0, 4).join('/'); // /Library/Application Support/<Folder>
    return {
      category: 'storage',
      severity: 'info',
      title: `Stored data in ~${dir}`,
      detail: `${op} ~${rel}`,
      dedupKey: `store:${dir}`,
      data: { path: filePath, op, dir: `~${dir}` },
    };
  }
  return null;
}

function ownsPath(app, filePath) {
  if (!app || !app.appName) return false;
  const n = app.appName.toLowerCase();
  const p = filePath.toLowerCase();
  if (n.includes('chrome') && p.includes('/google/chrome')) return true;
  if (n.includes('brave') && p.includes('bravesoftware')) return true;
  if (n.includes('edge') && p.includes('microsoft edge')) return true;
  if (n === 'arc' && p.includes('/arc/')) return true;
  if (n.includes('firefox') && p.includes('/firefox/')) return true;
  return false;
}

// ---------------------------------------------------------------------------
// 3. IOKit user clients (device access)
// ---------------------------------------------------------------------------

const IOKIT_RULES = [
  { match: /^IOHIDLibUserClient$|IOHIDEventServiceUserClient|IOHIDParamUserClient/, category: 'peripherals', severity: 'medium', title: 'Opened keyboard / mouse / input devices', key: 'hid' },
  { match: /IOUSBDeviceUserClient|IOUSBHostDeviceUserClient|IOUSBInterfaceUserClient|IOUSBHostInterfaceUserClient/, category: 'peripherals', severity: 'medium', title: 'Opened a USB device', key: 'usb' },
  { match: /IOBluetooth/, category: 'peripherals', severity: 'medium', title: 'Accessed Bluetooth hardware', key: 'bluetooth' },
  { match: /AppleCamera|AppleH\d+CamIn|VDCAssistant|IOVideo/i, category: 'camera_mic', severity: 'high', title: 'Opened the camera hardware', key: 'camera-hw' },
  { match: /AppleSMC/, category: 'hardware_id', severity: 'low', title: 'Read hardware sensors (SMC)', key: 'smc' },
  { match: /AppleKeyStore/, category: 'sensitive_files', severity: 'medium', title: 'Accessed the hardware key store', key: 'keystore' },
  { match: /IOFireWire|IOSerialBSD|IOThunderbolt/, category: 'peripherals', severity: 'low', title: 'Accessed external ports (Thunderbolt / serial)', key: 'ports-hw' },
  { match: /AppleMultitouch|AppleMTDevice/, category: 'peripherals', severity: 'low', title: 'Accessed trackpad hardware', key: 'trackpad' },
];

function classifyIOKit(userClientClass, userClientType) {
  if (!userClientClass) return null;
  for (const r of IOKIT_RULES) {
    if (r.match.test(userClientClass)) {
      return {
        category: r.category,
        severity: r.severity,
        title: r.title,
        detail: `IOKit user client ${userClientClass}${userClientType != null ? ` (type ${userClientType})` : ''}`,
        dedupKey: `iokit:${r.key}`,
        data: { userClientClass },
      };
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// 4. XPC services an app connects to (macOS 14+)
// ---------------------------------------------------------------------------

const XPC_RULES = [
  { match: /^com\.apple\.locationd/, category: 'camera_mic', severity: 'medium', title: 'Contacted the location service', key: 'locationd' },
  { match: /^com\.apple\.tccd/, category: 'permission', severity: 'info', title: 'Checked a privacy permission', key: 'tccd' },
  { match: /^com\.apple\.cmio|com\.apple\.cmio\.registerassistantservice/, category: 'camera_mic', severity: 'low', title: 'Contacted the camera service', key: 'cmio' },
  { match: /^com\.apple\.securityd|^com\.apple\.SecurityServer/, category: 'sensitive_files', severity: 'low', title: 'Contacted the Keychain service', key: 'securityd' },
  { match: /^com\.apple\.pasteboard/, category: 'sensitive_files', severity: 'info', title: 'Accessed the clipboard service', key: 'pasteboard' },
  { match: /^com\.apple\.screencapture|com\.apple\.replayd|ScreenCaptureKit/i, category: 'camera_mic', severity: 'medium', title: 'Contacted the screen capture service', key: 'screencapture' },
  { match: /^com\.apple\.contactsd|^com\.apple\.AddressBook/, category: 'sensitive_files', severity: 'medium', title: 'Contacted the Contacts service', key: 'contactsd' },
  { match: /^com\.apple\.CalendarAgent/, category: 'sensitive_files', severity: 'medium', title: 'Contacted the Calendar service', key: 'calendar' },
  { match: /^com\.apple\.photoanalysisd|com\.apple\.photos\./, category: 'sensitive_files', severity: 'medium', title: 'Contacted the Photos service', key: 'photos' },
  { match: /^com\.apple\.bluetoothd/, category: 'peripherals', severity: 'low', title: 'Contacted the Bluetooth service', key: 'bluetoothd' },
  { match: /^com\.apple\.airportd|com\.apple\.wifi/, category: 'network', severity: 'low', title: 'Queried Wi-Fi information', key: 'wifi' },
  { match: /^com\.apple\.mdmclient|com\.apple\.ManagedClient/, category: 'security_posture', severity: 'high', title: 'Queried MDM enrollment', key: 'mdm-xpc' },
];

function classifyXpc(serviceName) {
  if (!serviceName) return null;
  for (const r of XPC_RULES) {
    if (r.match.test(serviceName)) {
      return {
        category: r.category,
        severity: r.severity,
        title: r.title,
        detail: `XPC ${serviceName}`,
        dedupKey: `xpc:${r.key}`,
        data: { service: serviceName },
      };
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// 5. Privacy permissions (TCC services)
// ---------------------------------------------------------------------------

const TCC_SERVICES = {
  kTCCServiceCamera: { label: 'Camera', severity: 'high', category: 'camera_mic' },
  kTCCServiceMicrophone: { label: 'Microphone', severity: 'high', category: 'camera_mic' },
  kTCCServiceScreenCapture: { label: 'Screen recording', severity: 'high', category: 'permission' },
  kTCCServiceAccessibility: { label: 'Accessibility (control your Mac)', severity: 'high', category: 'permission' },
  kTCCServiceListenEvent: { label: 'Input Monitoring (keystrokes)', severity: 'critical', category: 'permission' },
  kTCCServicePostEvent: { label: 'Send keystrokes / clicks', severity: 'high', category: 'permission' },
  kTCCServiceSystemPolicyAllFiles: { label: 'Full Disk Access', severity: 'high', category: 'permission' },
  kTCCServiceSystemPolicyDesktopFolder: { label: 'Desktop folder', severity: 'medium', category: 'permission' },
  kTCCServiceSystemPolicyDocumentsFolder: { label: 'Documents folder', severity: 'medium', category: 'permission' },
  kTCCServiceSystemPolicyDownloadsFolder: { label: 'Downloads folder', severity: 'medium', category: 'permission' },
  kTCCServiceSystemPolicyNetworkVolumes: { label: 'Network volumes', severity: 'low', category: 'permission' },
  kTCCServiceSystemPolicyRemovableVolumes: { label: 'Removable drives', severity: 'low', category: 'permission' },
  kTCCServiceAddressBook: { label: 'Contacts', severity: 'high', category: 'permission' },
  kTCCServiceCalendar: { label: 'Calendar', severity: 'medium', category: 'permission' },
  kTCCServiceReminders: { label: 'Reminders', severity: 'medium', category: 'permission' },
  kTCCServicePhotos: { label: 'Photos', severity: 'high', category: 'permission' },
  kTCCServicePhotosAdd: { label: 'Add to Photos', severity: 'low', category: 'permission' },
  kTCCServiceMediaLibrary: { label: 'Media library', severity: 'low', category: 'permission' },
  kTCCServiceAppleEvents: { label: 'Control other apps (Automation)', severity: 'medium', category: 'permission' },
  kTCCServiceBluetoothAlways: { label: 'Bluetooth', severity: 'medium', category: 'permission' },
  kTCCServiceUserTracking: { label: 'Tracking across apps', severity: 'medium', category: 'permission' },
  kTCCServiceLocation: { label: 'Location', severity: 'high', category: 'camera_mic' },
  kTCCServiceDeveloperTool: { label: 'Developer tools', severity: 'low', category: 'permission' },
  kTCCServiceSpeechRecognition: { label: 'Speech recognition', severity: 'medium', category: 'permission' },
  kTCCServiceFocusStatus: { label: 'Focus status', severity: 'low', category: 'permission' },
  kTCCServiceEndpointSecurityClient: { label: 'Endpoint Security (system monitoring)', severity: 'high', category: 'permission' },
  kTCCServiceFileProviderDomain: { label: 'File provider', severity: 'low', category: 'permission' },
  kTCCServiceWebBrowserPublicKeyCredential: { label: 'Passkeys', severity: 'medium', category: 'permission' },
};

const AUTH_VALUE = { 0: 'denied', 1: 'unknown', 2: 'allowed', 3: 'limited', 4: 'add-only', 5: 'pending' };

function classifyTcc({ service, authValue, preflight, functionName }) {
  const meta = TCC_SERVICES[service] || { label: service.replace(/^kTCCService/, ''), severity: 'low', category: 'permission' };
  const result = AUTH_VALUE[authValue] || 'checked';
  const verb = preflight ? 'Checked access to' : 'Requested access to';
  // Plain checks (preflight) of already-granted permissions are common: downgrade.
  let severity = meta.severity;
  if (preflight) severity = downgrade(severity, 2);
  else if (result === 'denied') severity = downgrade(severity, 1);
  return {
    category: meta.category,
    severity,
    title: `${verb} ${meta.label} (${result})`,
    detail: `${service}${functionName ? ` via ${functionName}` : ''}`,
    dedupKey: `tcc:${service}:${preflight ? 'check' : 'request'}:${result}`,
    data: { service, result, preflight: Boolean(preflight) },
  };
}

function classifyTccModify({ service, right, reason }) {
  const meta = TCC_SERVICES[service] || { label: service, severity: 'medium', category: 'permission' };
  return {
    category: 'permission',
    severity: meta.severity,
    title: `Permission changed: ${meta.label} → ${right}`,
    detail: reason ? `reason: ${reason}` : service,
    dedupKey: `tccmod:${service}:${right}`,
    data: { service, right, reason },
  };
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

const ORDER = ['info', 'low', 'medium', 'high', 'critical'];
function downgrade(sev, steps = 1) {
  return ORDER[Math.max(0, ORDER.indexOf(sev) - steps)];
}
function upgrade(sev, steps = 1) {
  return ORDER[Math.min(ORDER.length - 1, ORDER.indexOf(sev) + steps)];
}

function isPrivateIp(ip) {
  return (
    /^10\./.test(ip) ||
    /^192\.168\./.test(ip) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(ip) ||
    /^169\.254\./.test(ip) ||
    /^(fe80|fc|fd)/i.test(ip)
  );
}
function isLoopback(ip) {
  return /^127\./.test(ip) || ip === '::1';
}

module.exports = {
  classifyExec,
  classifyFile,
  classifyIOKit,
  classifyXpc,
  classifyTcc,
  classifyTccModify,
  FILE_PREFILTER,
  TCC_SERVICES,
  downgrade,
  upgrade,
  isPrivateIp,
  isLoopback,
  shortArgs,
  homedir: os.homedir,
};
