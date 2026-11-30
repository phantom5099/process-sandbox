import { existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ProcessSandboxError,
  type ConfinedProcess,
  type ProcessSandboxPolicy,
} from '../types.js';
import { buildCapabilitySid } from './sid.js';
import { createPrivateSandboxTemp, grantDirectoryWrite } from './acl.js';

const WINDOWS_DENIAL_SIGNATURES: readonly RegExp[] = [
  /access is denied/i,
  /拒绝访问/,
  /EACCES/i,
  /EPERM/i,
  /UnauthorizedAccess/i,
];

function resolveRunnerPath(): string {
  const here = dirname(fileURLToPath(import.meta.url));
  const jsRunner = resolve(here, 'runner.js');
  if (existsSync(jsRunner)) return jsRunner;
  const tsRunner = resolve(here, 'runner.ts');
  if (existsSync(tsRunner)) return tsRunner;
  throw new ProcessSandboxError(
    'SANDBOX_UNAVAILABLE',
    `Windows sandbox runner script not found next to ${here}`
  );
}

function buildCleanEnv(
  baseEnv: Readonly<Record<string, string | undefined>>
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(baseEnv)) {
    if (v !== undefined) out[k] = v;
  }
  return out;
}

export async function confineWindows(
  argv: readonly string[],
  policy: ProcessSandboxPolicy
): Promise<ConfinedProcess> {
  const capabilitySids: string[] = [];
  const tempSid = buildCapabilitySid();
  capabilitySids.push(tempSid);

  const { tempDir, cleanup } = await createPrivateSandboxTemp(tempSid);

  try {
    if (policy.mode === 'workspace-write') {
      const workspaceSid = buildCapabilitySid(resolve(policy.workspaceRoot).toLowerCase());
      capabilitySids.push(workspaceSid);
      grantDirectoryWrite(policy.workspaceRoot, workspaceSid, true);

      for (const extraRoot of policy.additionalWritableRoots ?? []) {
        const extraSid = buildCapabilitySid(resolve(extraRoot).toLowerCase());
        capabilitySids.push(extraSid);
        grantDirectoryWrite(extraRoot, extraSid, true);
      }
    }
  } catch (err) {
    await cleanup();
    throw err;
  }

  const runnerPath = resolveRunnerPath();
  const nodeBin = policy.nodeExecutable ?? process.execPath;
  const env = buildCleanEnv(policy.baseEnv ?? process.env);
  env.TEMP = tempDir;
  env.TMP = tempDir;
  env.CC_PROCESS_SANDBOX_PAYLOAD = JSON.stringify({
    argv,
    capabilitySids,
  });

  return {
    argv: [nodeBin, runnerPath],
    env,
    enforcement: 'partial',
    runner: 'windows-acl',
    denialSignatures: WINDOWS_DENIAL_SIGNATURES,
    cleanup,
  };
}
