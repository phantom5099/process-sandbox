import { execFile } from 'node:child_process';
import { access } from 'node:fs/promises';
import { promisify } from 'node:util';
import {
  ProcessSandboxError,
  type ConfinedProcess,
  type ProcessSandboxPolicy,
} from './types.js';

const execFileAsync = promisify(execFile);

const LINUX_DENIAL_SIGNATURES: readonly RegExp[] = [
  /read-only file system/i,
  /permission denied/i,
  /operation not permitted/i,
];

async function hasExecutable(name: string): Promise<boolean> {
  try {
    await execFileAsync('which', [name]);
    return true;
  } catch {
    return false;
  }
}

export async function confineLinux(
  argv: readonly string[],
  policy: ProcessSandboxPolicy
): Promise<ConfinedProcess> {
  if (!(await hasExecutable('bwrap'))) {
    throw new ProcessSandboxError(
      'SANDBOX_UNAVAILABLE',
      'bubblewrap (bwrap) is required for restricted command execution on Linux'
    );
  }

  const args: string[] = [
    'bwrap',
    '--die-with-parent',
    '--unshare-user-try',
    '--unshare-pid',
    ...(policy.networkMode === 'none' ? ['--unshare-net'] : []),
    '--dev',
    '/dev',
    '--proc',
    '/proc',
    '--tmpfs',
    '/tmp',
  ];

  for (const root of ['/usr', '/bin', '/lib', '/lib64', '/etc']) {
    try {
      await access(root);
      args.push('--ro-bind', root, root);
    } catch {
      // Optional system directories are omitted if absent.
    }
  }

  const bindFlag = policy.mode === 'read-only' ? '--ro-bind' : '--bind';
  args.push(bindFlag, policy.workspaceRoot, policy.workspaceRoot, '--chdir', policy.workspaceRoot);

  if (policy.mode === 'workspace-write') {
    for (const root of policy.additionalWritableRoots ?? []) {
      args.push('--bind', root, root);
    }
  }

  return {
    argv: [...args, '--', ...argv],
    enforcement: 'full',
    runner: 'bwrap',
    denialSignatures: LINUX_DENIAL_SIGNATURES,
  };
}
