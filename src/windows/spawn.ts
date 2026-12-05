import koffi from 'koffi';
import {
  CREATE_SUSPENDED,
  CREATE_UNICODE_ENVIRONMENT,
  HANDLE_FLAG_INHERIT,
  INFINITE,
  JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
  JobObjectExtendedLimitInformation,
  STARTF_USESHOWWINDOW,
  STARTF_USESTDHANDLES,
  STD_ERROR_HANDLE,
  STD_INPUT_HANDLE,
  STD_OUTPUT_HANDLE,
  SW_HIDE,
  WAIT_OBJECT_0,
  loadWin32,
  win32Error,
} from './win32.js';
import { createWriteRestrictedToken } from './token.js';

function quoteWinArg(arg: string): string {
  if (arg.length === 0) return '""';
  if (!/[\s"&|<>^()]/.test(arg)) return arg;
  let out = '"';
  let backslashes = 0;
  for (const ch of arg) {
    if (ch === '\\') {
      backslashes++;
    } else if (ch === '"') {
      out += '\\'.repeat(backslashes * 2 + 1) + '"';
      backslashes = 0;
    } else {
      if (backslashes > 0) {
        out += '\\'.repeat(backslashes);
        backslashes = 0;
      }
      out += ch;
    }
  }
  if (backslashes > 0) out += '\\'.repeat(backslashes * 2);
  return out + '"';
}

/** Formats argv into a Windows CreateProcess command line, preserving cmd.exe /c verbatim payload. */
export function buildWindowsCommandLine(argv: readonly string[]): string {
  const [program, ...rest] = argv;
  if (!program) return '';
  const lower = program.toLowerCase();
  if ((lower === 'cmd' || lower === 'cmd.exe' || lower.endsWith('\\cmd.exe')) && rest.length >= 2) {
    const cIndex = rest.findIndex((a) => a.toLowerCase() === '/c' || a.toLowerCase() === '/k');
    if (cIndex !== -1 && cIndex === rest.length - 2) {
      const prefix = [quoteWinArg(program), ...rest.slice(0, cIndex + 1).map(quoteWinArg)];
      const rawCommand = rest[cIndex + 1]!;
      return `${prefix.join(' ')} "${rawCommand}"`;
    }
  }
  return [quoteWinArg(program), ...rest.map(quoteWinArg)].join(' ');
}

function toUtf16NullTerminated(str: string): Buffer {
  return Buffer.from(str + '\0', 'utf16le');
}

function buildUnicodeEnvironmentBlock(env: Readonly<Record<string, string | undefined>>): Buffer {
  const entries = Object.entries(env)
    .filter((entry): entry is [string, string] => entry[1] !== undefined && !entry[0].startsWith('='))
    .sort(([a], [b]) => a.toUpperCase().localeCompare(b.toUpperCase()));
  const block = entries.map(([k, v]) => `${k}=${v}`).join('\0') + '\0\0';
  return Buffer.from(block, 'utf16le');
}

function resolveExecutablePath(program: string): string | null {
  if (/^[a-zA-Z]:[\\/]/.test(program) || program.startsWith('\\\\')) return program;
  return null;
}

export interface RunRestrictedOptions {
  readonly argv: readonly string[];
  readonly cwd: string;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly capabilitySids: readonly string[];
}

/**
 * Spawns argv directly under a write-restricted Low Integrity token inheriting current stdio,
 * waits for completion, and returns the child exit code.
 */
export function runRestrictedProcessSync(opts: RunRestrictedOptions): number {
  const w = loadWin32();
  const token = createWriteRestrictedToken(opts.capabilitySids);
  const job = w.CreateJobObjectW(null, null);

  let hProcess: unknown = null;
  let hThread: unknown = null;

  try {
    if (job) {
      const limitInfo = {
        BasicLimitInformation: {
          PerProcessUserTimeLimit: 0,
          PerJobUserTimeLimit: 0,
          LimitFlags: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
          MinimumWorkingSetSize: 0,
          MaximumWorkingSetSize: 0,
          ActiveProcessLimit: 0,
          Affinity: 0,
          PriorityClass: 0,
          SchedulingClass: 0,
        },
        IoInfo: {
          ReadOperationCount: 0,
          WriteOperationCount: 0,
          OtherOperationCount: 0,
          ReadTransferCount: 0,
          WriteTransferCount: 0,
          OtherTransferCount: 0,
        },
        ProcessMemoryLimit: 0,
        JobMemoryLimit: 0,
        PeakProcessMemoryUsed: 0,
        PeakJobMemoryUsed: 0,
      };
      w.SetInformationJobObject(
        job,
        JobObjectExtendedLimitInformation,
        limitInfo,
        koffi.sizeof(w.JOBOBJECT_EXTENDED_LIMIT_INFORMATION)
      );
    }

    const hStdInput = w.GetStdHandle(STD_INPUT_HANDLE);
    const hStdOutput = w.GetStdHandle(STD_OUTPUT_HANDLE);
    const hStdError = w.GetStdHandle(STD_ERROR_HANDLE);
    for (const h of [hStdInput, hStdOutput, hStdError]) {
      if (h) w.SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    }

    // Passing an empty string ("") for lpDesktop instructs CreateProcessAsUserW to assign
    // the logon session's desktop (e.g., WinSta0\Default with Low IL label, or a non-interactive
    // desktop in Session 0) instead of inheriting a custom/Medium-IL parent desktop that causes
    // user32.dll initialization to fail with 0xC0000142 (STATUS_DLL_INIT_FAILED).
    // Use STARTF_USESHOWWINDOW + SW_HIDE (instead of CREATE_NO_WINDOW, which can also fail with
    // 0xC0000142 under Low IL) so GUI parents do not flash visible console windows.
    const desktopBuf = toUtf16NullTerminated('');

    const startupInfo = {
      cb: koffi.sizeof(w.STARTUPINFOW),
      lpReserved: null,
      lpDesktop: desktopBuf,
      lpTitle: null,
      dwX: 0,
      dwY: 0,
      dwXSize: 0,
      dwYSize: 0,
      dwXCountChars: 0,
      dwYCountChars: 0,
      dwFillAttribute: 0,
      dwFlags: STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW,
      wShowWindow: SW_HIDE,
      cbReserved2: 0,
      lpReserved2: null,
      hStdInput,
      hStdOutput,
      hStdError,
    };

    const processInfo = {
      hProcess: null as unknown,
      hThread: null as unknown,
      dwProcessId: 0,
      dwThreadId: 0,
    };

    const cmdLineBuf = toUtf16NullTerminated(buildWindowsCommandLine(opts.argv));
    const envBuf = buildUnicodeEnvironmentBlock(opts.env);
    const appName = resolveExecutablePath(opts.argv[0] ?? '');

    const created = w.CreateProcessAsUserW(
      token,
      appName,
      cmdLineBuf,
      null,
      null,
      1,
      CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED,
      envBuf,
      opts.cwd,
      startupInfo,
      processInfo
    );
    if (!created) {
      throw win32Error('CreateProcessAsUserW', w.GetLastError());
    }

    hProcess = processInfo.hProcess;
    hThread = processInfo.hThread;

    if (job && hProcess) {
      w.AssignProcessToJobObject(job, hProcess);
    }
    if (hThread) {
      w.ResumeThread(hThread);
    }

    const waitResult = w.WaitForSingleObject(hProcess, INFINITE);
    if (waitResult !== WAIT_OBJECT_0) {
      throw win32Error('WaitForSingleObject', w.GetLastError());
    }

    const exitCodeArr = new Uint32Array(1);
    if (!w.GetExitCodeProcess(hProcess, exitCodeArr)) {
      throw win32Error('GetExitCodeProcess', w.GetLastError());
    }
    return exitCodeArr[0] ?? 1;
  } finally {
    if (hThread) w.CloseHandle(hThread);
    if (hProcess) w.CloseHandle(hProcess);
    if (job) w.CloseHandle(job);
    w.CloseHandle(token);
  }
}
