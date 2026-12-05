import koffi from 'koffi';
import {
  DISABLE_MAX_PRIVILEGE,
  LOW_INTEGRITY_SID,
  LUA_TOKEN,
  SE_GROUP_INTEGRITY,
  TOKEN_ADJUST_DEFAULT,
  TOKEN_ADJUST_GROUPS,
  TOKEN_ASSIGN_PRIMARY,
  TOKEN_DUPLICATE,
  TOKEN_QUERY,
  TokenIntegrityLevel,
  TokenLogonSid,
  WORLD_SID,
  WRITE_RESTRICTED,
  type Win32Bindings,
  loadWin32,
  win32Error,
} from './win32.js';
import { withConvertedSid } from './sid.js';

/**
 * Queries the current logon session SID (`S-1-5-5-X-Y`) from `token` via `TokenLogonSid`.
 * Returns `null` if the token has no logon SID (e.g., certain non-interactive tokens).
 */
function queryTokenLogonSid(w: Win32Bindings, token: unknown): string | null {
  const needed = new Uint32Array(1);
  w.GetTokenInformation(token, TokenLogonSid, null, 0, needed);
  const length = needed[0] ?? 0;
  if (length < koffi.sizeof(w.TOKEN_GROUPS_HEAD)) return null;

  const buf = Buffer.alloc(length);
  if (!w.GetTokenInformation(token, TokenLogonSid, buf, buf.length, needed)) {
    return null;
  }

  const groups = koffi.decode(buf, w.TOKEN_GROUPS_HEAD) as {
    GroupCount: number;
    FirstGroup: { Sid: unknown; Attributes: number };
  };
  if (groups.GroupCount < 1 || !groups.FirstGroup.Sid) return null;

  const sidStrPtrOut: unknown[] = [null];
  if (!w.ConvertSidToStringSidW(groups.FirstGroup.Sid, sidStrPtrOut) || !sidStrPtrOut[0]) {
    return null;
  }
  const sidStrPtr = sidStrPtrOut[0];
  try {
    return koffi.decode(sidStrPtr, 'char16', -1) as string;
  } finally {
    w.LocalFree(sidStrPtr);
  }
}

/**
 * Creates a WRITE_RESTRICTED + Low Integrity primary token from the current process token.
 * Reads use the normal token SIDs; writes/deletes additionally require a matching restricting SID ACE
 * and a Low Mandatory Integrity label on the target object.
 */
export function createWriteRestrictedToken(capabilitySids: readonly string[]): unknown {
  const w = loadWin32();
  const processTokenOut: unknown[] = [null];
  const desiredAccess =
    TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_GROUPS;

  if (!w.OpenProcessToken(w.GetCurrentProcess(), desiredAccess, processTokenOut) || !processTokenOut[0]) {
    throw win32Error('OpenProcessToken', w.GetLastError());
  }
  const baseToken = processTokenOut[0];

  const convertedSids: unknown[] = [];
  try {
    // Include:
    // - Explicit capability SIDs (sandbox temp dir, workspace roots in workspace-write mode)
    // - WORLD_SID (S-1-1-0 / Everyone): needed by .NET CLR (powershell.exe) and \Device\Null;
    //   disk writes remain blocked by Low Integrity MIC (NO_WRITE_UP) + NTFS DACLs.
    // - Current logon SID (S-1-5-5-X-Y): needed by user32.dll to open the logon Window Station
    //   and Desktop without mutating their DACLs (prevents 0xC0000142 STATUS_DLL_INIT_FAILED).
    const restrictingSidSet = new Set<string>(capabilitySids);
    restrictingSidSet.add(WORLD_SID);
    const logonSid = queryTokenLogonSid(w, baseToken);
    if (logonSid) {
      restrictingSidSet.add(logonSid);
    }

    for (const sidStr of restrictingSidSet) {
      const out: unknown[] = [null];
      if (!w.ConvertStringSidToSidW(sidStr, out) || !out[0]) {
        throw win32Error(`ConvertStringSidToSidW(${sidStr})`, w.GetLastError());
      }
      convertedSids.push(out[0]);
    }

    const sidsToRestrict = convertedSids.map((sidPtr) => ({ Sid: sidPtr, Attributes: 0 }));
    const restrictedTokenOut: unknown[] = [null];
    const flags = WRITE_RESTRICTED | DISABLE_MAX_PRIVILEGE | LUA_TOKEN;

    const ok = w.CreateRestrictedToken(
      baseToken,
      flags,
      0,
      null,
      0,
      null,
      sidsToRestrict.length,
      sidsToRestrict,
      restrictedTokenOut
    );
    if (!ok || !restrictedTokenOut[0]) {
      throw win32Error('CreateRestrictedToken', w.GetLastError());
    }

    const restrictedToken = restrictedTokenOut[0];
    try {
      withConvertedSid(LOW_INTEGRITY_SID, (lowSidPtr) => {
        const label = {
          Label: {
            Sid: lowSidPtr,
            Attributes: SE_GROUP_INTEGRITY,
          },
        };
        const setOk = w.SetTokenInformation(
          restrictedToken,
          TokenIntegrityLevel,
          label,
          koffi.sizeof(w.TOKEN_MANDATORY_LABEL)
        );
        if (!setOk) {
          throw win32Error('SetTokenInformation(TokenIntegrityLevel)', w.GetLastError());
        }
      });
      return restrictedToken;
    } catch (err) {
      w.CloseHandle(restrictedToken);
      throw err;
    }
  } finally {
    for (const sidPtr of convertedSids) w.LocalFree(sidPtr);
    w.CloseHandle(baseToken);
  }
}
