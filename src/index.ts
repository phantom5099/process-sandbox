import {
  ProcessSandboxError,
  type ConfinedProcess,
  type ProcessSandboxPolicy,
} from './types.js';
import { confineLinux } from './linux.js';
import { confineDarwin } from './darwin.js';
import { confineWindows } from './windows/index.js';

export * from './types.js';
export { buildWindowsCommandLine } from './windows/spawn.js';

export async function confineProcess(
  argv: readonly string[],
  policy: ProcessSandboxPolicy
): Promise<ConfinedProcess> {
  if (argv.length === 0) {
    throw new ProcessSandboxError('SANDBOX_INVALID_POLICY', 'argv must not be empty');
  }
  if (!policy.workspaceRoot) {
    throw new ProcessSandboxError('SANDBOX_INVALID_POLICY', 'workspaceRoot is required');
  }

  if (policy.mode === 'danger-full-access') {
    return {
      argv: [...argv],
      enforcement: 'disabled',
      runner: 'none',
      denialSignatures: [],
    };
  }

  if (process.platform === 'linux') {
    return confineLinux(argv, policy);
  }
  if (process.platform === 'darwin') {
    return confineDarwin(argv, policy);
  }
  if (process.platform === 'win32') {
    return confineWindows(argv, policy);
  }

  throw new ProcessSandboxError(
    'SANDBOX_UNAVAILABLE',
    `No OS sandbox provider is available for ${process.platform}`
  );
}
