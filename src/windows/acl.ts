import { mkdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import {
  CONTAINER_INHERIT_ACE,
  DACL_SECURITY_INFORMATION,
  FILE_ALL_WRITE_ACCESS,
  GRANT_ACCESS,
  LABEL_SECURITY_INFORMATION,
  LOW_MANDATORY_LABEL_SDDL,
  NO_MULTIPLE_TRUSTEE,
  OBJECT_INHERIT_ACE,
  SDDL_REVISION_1,
  SE_FILE_OBJECT,
  TRUSTEE_IS_SID,
  TRUSTEE_IS_UNKNOWN,
  loadWin32,
  win32Error,
} from './win32.js';
import { withConvertedSid } from './sid.js';

/** Process-lifetime cache of (canonicalDir + capabilitySid) already materialized to avoid O(N) re-propagation. */
const grantedRootsCache = new Set<string>();

function applyLowMandatoryLabel(dirPath: string): void {
  const w = loadWin32();
  const sdOut: unknown[] = [null];
  if (
    !w.ConvertStringSecurityDescriptorToSecurityDescriptorW(
      LOW_MANDATORY_LABEL_SDDL,
      SDDL_REVISION_1,
      sdOut,
      null
    ) ||
    !sdOut[0]
  ) {
    throw win32Error('ConvertStringSecurityDescriptorToSecurityDescriptorW', w.GetLastError());
  }

  const sdPtr = sdOut[0];
  try {
    const present = new Int32Array(1);
    const defaulted = new Int32Array(1);
    const saclOut: unknown[] = [null];
    if (!w.GetSecurityDescriptorSacl(sdPtr, present, saclOut, defaulted) || !present[0] || !saclOut[0]) {
      throw win32Error('GetSecurityDescriptorSacl', w.GetLastError());
    }
    const err = w.SetNamedSecurityInfoW(
      dirPath,
      SE_FILE_OBJECT,
      LABEL_SECURITY_INFORMATION,
      null,
      null,
      null,
      saclOut[0]
    );
    if (err !== 0) {
      throw win32Error(`SetNamedSecurityInfoW(LABEL, ${dirPath})`, err);
    }
  } finally {
    w.LocalFree(sdPtr);
  }
}

function applyCapabilityWriteDacl(dirPath: string, capabilitySid: string): void {
  const w = loadWin32();
  const oldDaclOut: unknown[] = [null];
  const sdOut: unknown[] = [null];

  const getErr = w.GetNamedSecurityInfoW(
    dirPath,
    SE_FILE_OBJECT,
    DACL_SECURITY_INFORMATION,
    null,
    null,
    oldDaclOut,
    null,
    sdOut
  );
  if (getErr !== 0) {
    throw win32Error(`GetNamedSecurityInfoW(${dirPath})`, getErr);
  }

  const sdPtr = sdOut[0];
  try {
    withConvertedSid(capabilitySid, (sidPtr) => {
      const explicitAccess = [
        {
          grfAccessPermissions: FILE_ALL_WRITE_ACCESS,
          grfAccessMode: GRANT_ACCESS,
          grfInheritance: OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
          Trustee: {
            pMultipleTrustee: null,
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sidPtr,
          },
        },
      ];
      const newDaclOut: unknown[] = [null];
      const aclErr = w.SetEntriesInAclW(1, explicitAccess, oldDaclOut[0], newDaclOut);
      if (aclErr !== 0 || !newDaclOut[0]) {
        throw win32Error(`SetEntriesInAclW(${dirPath})`, aclErr || w.GetLastError());
      }
      const newDacl = newDaclOut[0];
      try {
        const setErr = w.SetNamedSecurityInfoW(
          dirPath,
          SE_FILE_OBJECT,
          DACL_SECURITY_INFORMATION,
          null,
          null,
          newDacl,
          null
        );
        if (setErr !== 0) {
          throw win32Error(`SetNamedSecurityInfoW(DACL, ${dirPath})`, setErr);
        }
      } finally {
        w.LocalFree(newDacl);
      }
    });
  } finally {
    if (sdPtr) w.LocalFree(sdPtr);
  }
}

export function grantDirectoryWrite(dirPath: string, capabilitySid: string, cacheable: boolean): void {
  const canonical = resolve(dirPath);
  const cacheKey = `${canonical.toLowerCase()}::${capabilitySid}`;
  if (cacheable && grantedRootsCache.has(cacheKey)) return;

  applyCapabilityWriteDacl(canonical, capabilitySid);
  applyLowMandatoryLabel(canonical);

  if (cacheable) grantedRootsCache.add(cacheKey);
}

export async function createPrivateSandboxTemp(capabilitySid: string): Promise<{
  readonly tempDir: string;
  readonly cleanup: () => Promise<void>;
}> {
  const tempDir = join(tmpdir(), `cc-sbx-${randomUUID().slice(0, 12)}`);
  await mkdir(tempDir, { recursive: true });
  try {
    grantDirectoryWrite(tempDir, capabilitySid, false);
  } catch (err) {
    await rm(tempDir, { recursive: true, force: true }).catch(() => {});
    throw err;
  }
  return {
    tempDir,
    cleanup: async () => {
      await rm(tempDir, { recursive: true, force: true }).catch(() => {});
    },
  };
}
