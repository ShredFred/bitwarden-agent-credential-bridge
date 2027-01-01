import { win32 } from 'node:path';

// A clean hosted image can take tens of seconds to start Windows PowerShell
// with an empty environment and initialize its built-in modules and Add-Type.
// Keep a single hard ceiling for cold start, execution and output collection.
export const WINDOWS_PROBE_TIMEOUT_MS = 60_000;

export function windowsNativeProbeEnv(systemRoot, temp) {
  const system32 = win32.join(systemRoot, 'System32');
  const psHome = win32.join(system32, 'WindowsPowerShell', 'v1.0');
  return {
    SystemRoot: systemRoot,
    WINDIR: systemRoot,
    SystemDrive: win32.parse(systemRoot).root.replace(/\\$/, ''),
    ComSpec: win32.join(system32, 'cmd.exe'),
    PATH: [system32, win32.join(system32, 'Wbem'), psHome, systemRoot].join(';'),
    PATHEXT: '.COM;.EXE;.BAT;.CMD',
    PSModulePath: win32.join(psHome, 'Modules'),
    TEMP: temp,
    TMP: temp,
  };
}
