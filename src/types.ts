export type ProcessSandboxMode = 'read-only' | 'workspace-write' | 'danger-full-access';

export type ProcessNetworkMode = 'none' | 'unrestricted';

export type ProcessEnforcement = 'full' | 'partial' | 'disabled';

export type ProcessSandboxRunner = 'bwrap' | 'seatbelt' | 'windows-acl' | 'none';

export type ProcessSandboxErrorCode =
  | 'SANDBOX_UNAVAILABLE'
  | 'SANDBOX_PREPARATION_FAILED'
  | 'SANDBOX_INVALID_POLICY';

export class ProcessSandboxError extends Error {
  readonly code: ProcessSandboxErrorCode;
  readonly win32ErrorCode?: number;

  constructor(
    code: ProcessSandboxErrorCode,
    message: string,
    opts?: { readonly cause?: unknown; readonly win32ErrorCode?: number }
  ) {
    super(message, opts?.cause !== undefined ? { cause: opts.cause } : undefined);
    this.name = 'ProcessSandboxError';
    this.code = code;
    if (opts?.win32ErrorCode !== undefined) {
      this.win32ErrorCode = opts.win32ErrorCode;
    }
  }
}

export interface ProcessSandboxPolicy {
  readonly mode: ProcessSandboxMode;
  readonly workspaceRoot: string;
  readonly additionalWritableRoots?: readonly string[];
  readonly networkMode?: ProcessNetworkMode;
  readonly sessionId?: string;
  /** Optional explicit Node.js binary used by the Windows runner wrapper. */
  readonly nodeExecutable?: string;
  /** Optional base environment merged into confined process env. */
  readonly baseEnv?: Readonly<Record<string, string | undefined>>;
}

export interface ConfinedProcess {
  readonly argv: readonly string[];
  readonly env?: Readonly<Record<string, string>>;
  readonly enforcement: ProcessEnforcement;
  readonly runner: ProcessSandboxRunner;
  readonly denialSignatures: readonly RegExp[];
  readonly cleanup?: () => Promise<void>;
}
