// Limit in-memory diagnostics for long-running local brokers. External log
// sinks receive the original stream of already-sanitized events.
export function recentLog(entries) {
  return entry => {
    if (entries.length >= 256) entries.splice(0, entries.length - 255);
    entries.push(entry);
  };
}
