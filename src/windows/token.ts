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
  WRITE_RESTRICTED,
  loadWin32,
  win32Error,
} from './win32.js';
import { withConvertedSid } from './sid.js';

/**
 * Creates a WRITE_RESTRICTED + Low Integrity primary token from the current process token.
 * Reads use the normal token SIDs; writes/deletes additionally require a matching restricting SID ACE.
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
    for (const sidStr of capabilitySids) {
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
