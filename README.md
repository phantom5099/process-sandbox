# @codingcode/process-sandbox

Cross-platform OS-level process confinement library with zero framework dependencies.

- **Linux**: Bubblewrap (`bwrap`) mount/PID/network namespaces (`enforcement: 'full'`)
- **macOS**: Seatbelt (`sandbox-exec`) profiles (`enforcement: 'full'`)
- **Windows**: Restricted Token (`WRITE_RESTRICTED | DISABLE_MAX_PRIVILEGE | LUA_TOKEN`) + Low Integrity Level + NTFS Capability SID ACL via `koffi` (`enforcement: 'partial'`)

## Usage

```ts
import { confineProcess } from '@codingcode/process-sandbox';

const confined = await confineProcess(['cmd.exe', '/d', '/s', '/c', 'echo hi'], {
  mode: 'read-only',
  workspaceRoot: process.cwd(),
});
try {
  // spawn(confined.argv[0], confined.argv.slice(1), { env: confined.env, shell: false })
} finally {
  await confined.cleanup?.();
}
```
