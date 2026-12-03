import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import {
  ProcessSandboxError,
  type ConfinedProcess,
  type ProcessSandboxPolicy,
} from './types.js';

const execFileAsync = promisify(execFile);

const DARWIN_DENIAL_SIGNATURES: readonly RegExp[] = [
  /operation not permitted/i,
  /permission denied/i,
  /sandbox-exec/i,
];

async function hasExecutable(name: string): Promise<boolean> {
  try {
    await execFileAsync('which', [name]);
    return true;
  } catch {
    return false;
  }
}

function buildSeatbeltProfile(policy: ProcessSandboxPolicy): string {
  const writableRoots =
    policy.mode === 'read-only'
      ? ['/dev/null', '/tmp', '/private/tmp']
      : [
          policy.workspaceRoot,
          ...(policy.additionalWritableRoots ?? []),
          '/dev/null',
          '/tmp',
          '/private/tmp',
        ];
  const writable = writableRoots.map((root) => `(subpath ${JSON.stringify(root)})`).join(' ');
  const network = policy.networkMode === 'none' ? '(deny network*)' : '(allow network*)';

  return `(version 1)
(deny default)
(allow process*)
(allow sysctl-read)
(allow file-read*)
(allow file-write* ${writable})
${network}`;
}

export async function confineDarwin(
  argv: readonly string[],
  policy: ProcessSandboxPolicy
): Promise<ConfinedProcess> {
  if (!(await hasExecutable('sandbox-exec'))) {
    throw new ProcessSandboxError(
      'SANDBOX_UNAVAILABLE',
      'sandbox-exec is required for restricted command execution on macOS'
    );
  }

  return {
    argv: ['sandbox-exec', '-p', buildSeatbeltProfile(policy), ...argv],
    enforcement: 'full',
    runner: 'seatbelt',
    denialSignatures: DARWIN_DENIAL_SIGNATURES,
  };
}
