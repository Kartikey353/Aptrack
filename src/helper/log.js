'use strict';
// Minimal logger. stdout/stderr go to /Library/Logs/Aptrack/helper.log when run by launchd.

function stamp() {
  return new Date().toISOString();
}

module.exports = {
  info: (...a) => console.log(stamp(), 'INFO', ...a),
  warn: (...a) => console.warn(stamp(), 'WARN', ...a),
  error: (...a) => console.error(stamp(), 'ERROR', ...a),
  debug: (...a) => {
    if (process.env.TRACKER_DEBUG) console.log(stamp(), 'DEBUG', ...a);
  },
};
