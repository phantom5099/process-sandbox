import { ProcessSandboxError } from '../types.js';
import { runRestrictedProcessSync } from './spawn.js';

interface RunnerPayload {
  readonly argv: readonly string[];
  readonly capabilitySids: readonly string[];
}

function main(): void {
  const raw = process.env.CC_PROCESS_SANDBOX_PAYLOAD;
  if (!raw) {
    process.stderr.write('[process-sandbox] Missing CC_PROCESS_SANDBOX_PAYLOAD\n');
    process.exit(126);
  }

  let payload: RunnerPayload;
  try {
    payload = JSON.parse(raw) as RunnerPayload;
  } catch (err) {
    process.stderr.write(`[process-sandbox] Invalid payload: ${String(err)}\n`);
    process.exit(126);
  }

  const childEnv: Record<string, string | undefined> = { ...process.env };
  delete childEnv.CC_PROCESS_SANDBOX_PAYLOAD;

  try {
    const code = runRestrictedProcessSync({
      argv: payload.argv,
      cwd: process.cwd(),
      env: childEnv,
      capabilitySids: payload.capabilitySids,
    });
    process.exit(code);
  } catch (err) {
    if (err instanceof ProcessSandboxError) {
      process.stderr.write(`[${err.code}] ${err.message}\n`);
    } else {
      process.stderr.write(`[SANDBOX_PREPARATION_FAILED] ${String(err)}\n`);
    }
    process.exit(126);
  }
}

main();
