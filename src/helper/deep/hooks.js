/*
 * Frida agent injected in deep mode. Reports API-level checks that leave no
 * system event: IOKit property reads (serial, UUID), device enumeration
 * (keyboards, mice, USB), sysctl, host UUID, network interfaces, process
 * listing, Keychain queries, window lists, and outgoing TLS plaintext.
 *
 * Works with Frida 16 and 17 (no ObjC bridge required).
 */
'use strict';

function findExport(name) {
  try {
    if (typeof Module.findGlobalExportByName === 'function') return Module.findGlobalExportByName(name);
    return Module.findExportByName(null, name);
  } catch (e) {
    return null;
  }
}

var lastSent = {};
function report(type, extra, throttleKey) {
  var key = type + '|' + (throttleKey || '');
  var now = Date.now();
  if (lastSent[key] && now - lastSent[key] < 2000) return;
  lastSent[key] = now;
  var msg = { t: type };
  if (extra) for (var k in extra) msg[k] = extra[k];
  send(msg);
}

var cfGetCString = null;
var cfGetLength = null;
(function () {
  var p = findExport('CFStringGetCString');
  var l = findExport('CFStringGetLength');
  if (p) cfGetCString = new NativeFunction(p, 'bool', ['pointer', 'pointer', 'long', 'uint32']);
  if (l) cfGetLength = new NativeFunction(l, 'long', ['pointer']);
})();

function cfString(ptrVal) {
  try {
    if (!cfGetCString || ptrVal.isNull()) return null;
    var buf = Memory.alloc(512);
    if (cfGetCString(ptrVal, buf, 512, 0x08000100)) return buf.readUtf8String();
  } catch (e) {}
  return null;
}

function hook(name, callbacks) {
  var addr = findExport(name);
  if (!addr) return false;
  try {
    Interceptor.attach(addr, callbacks);
    return true;
  } catch (e) {
    return false;
  }
}

var hooked = [];
function track(name, ok) {
  if (ok) hooked.push(name);
}

// --- IOKit -----------------------------------------------------------------
track('IORegistryEntryCreateCFProperty', hook('IORegistryEntryCreateCFProperty', {
  onEnter: function (args) {
    var key = cfString(args[1]);
    if (key) report('ioreg_prop', { key: key }, key);
  },
}));
track('IORegistryEntrySearchCFProperty', hook('IORegistryEntrySearchCFProperty', {
  onEnter: function (args) {
    var key = cfString(args[2]);
    if (key) report('ioreg_prop', { key: key }, key);
  },
}));
['IOServiceMatching', 'IOServiceNameMatching'].forEach(function (fn) {
  track(fn, hook(fn, {
    onEnter: function (args) {
      try {
        var name = args[0].readUtf8String();
        if (name) report('io_match', { name: name }, name);
      } catch (e) {}
    },
  }));
});
track('IOHIDManagerCopyDevices', hook('IOHIDManagerCopyDevices', {
  onEnter: function () {
    report('hid_copy', null, '');
  },
}));
track('IOHIDManagerOpen', hook('IOHIDManagerOpen', {
  onEnter: function () {
    report('hid_open', null, '');
  },
}));

// --- system identifiers -------------------------------------------------------
track('sysctlbyname', hook('sysctlbyname', {
  onEnter: function (args) {
    try {
      var n = args[0].readUtf8String();
      if (n && /^(hw\.|kern\.uuid|kern\.hostname|kern\.osversion|kern\.proc|kern\.boottime|machdep\.cpu|kern\.bootsessionuuid)/.test(n)) report('sysctl', { name: n }, n);
    } catch (e) {}
  },
}));
track('gethostuuid', hook('gethostuuid', {
  onEnter: function () {
    report('hostuuid', null, '');
  },
}));
track('getifaddrs', hook('getifaddrs', {
  onEnter: function () {
    report('ifaddrs', null, '');
  },
}));
track('proc_listpids', hook('proc_listpids', {
  onEnter: function () {
    report('listpids', null, '');
  },
}));
track('proc_listallpids', hook('proc_listallpids', {
  onEnter: function () {
    report('listpids', null, '');
  },
}));

// --- secrets / screen ---------------------------------------------------------
track('SecItemCopyMatching', hook('SecItemCopyMatching', {
  onEnter: function () {
    report('keychain', null, '');
  },
}));
track('CGWindowListCopyWindowInfo', hook('CGWindowListCopyWindowInfo', {
  onEnter: function () {
    report('windows', null, '');
  },
}));
track('CGWindowListCreateImage', hook('CGWindowListCreateImage', {
  onEnter: function () {
    report('screenshot', null, '');
  },
}));
track('CGPreflightScreenCaptureAccess', hook('CGPreflightScreenCaptureAccess', {
  onEnter: function () {
    report('screen_preflight', null, '');
  },
}));

// --- outgoing TLS plaintext (before encryption) -------------------------------
function printable(ptrVal, len) {
  var n = Math.min(len, 2048);
  if (n <= 0) return '';
  try {
    var bytes = new Uint8Array(ptrVal.readByteArray(n));
    var s = '';
    for (var i = 0; i < bytes.length; i++) {
      var c = bytes[i];
      s += c === 10 || c === 13 || c === 9 || (c >= 32 && c < 127) ? String.fromCharCode(c) : '.';
    }
    return s;
  } catch (e) {
    return '';
  }
}

['SSL_write', 'SSL_write_ex'].forEach(function (fn) {
  track(fn, hook(fn, {
    onEnter: function (args) {
      var len = args[2].toInt32();
      var preview = printable(args[1], len);
      if (preview) send({ t: 'plaintext', fn: fn, len: len, preview: preview });
    },
  }));
});
track('SSLWrite', hook('SSLWrite', {
  onEnter: function (args) {
    var len = args[2].toInt32();
    var preview = printable(args[1], len);
    if (preview) send({ t: 'plaintext', fn: 'SSLWrite', len: len, preview: preview });
  },
}));

send({ t: 'ready', hooks: hooked });
