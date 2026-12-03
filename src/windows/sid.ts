import { createHash, randomBytes } from 'node:crypto';
import { loadWin32, win32Error } from './win32.js';

/** Generates a unique NT-authority restricting SID (S-1-5-21-*) compatible with CreateRestrictedToken and NTFS DACLs. */
export function buildCapabilitySid(seed?: string): string {
  const bytes = seed
    ? createHash('sha256').update(`codingcode-process-sandbox:${seed}`).digest().subarray(0, 16)
    : randomBytes(16);
  const parts = [
    bytes.readUInt32LE(0),
    bytes.readUInt32LE(4),
    bytes.readUInt32LE(8),
    bytes.readUInt32LE(12),
  ];
  return `S-1-5-21-${parts.join('-')}`;
}

export function withConvertedSid<T>(sidString: string, fn: (sidPtr: unknown) => T): T {
  const w = loadWin32();
  const out: unknown[] = [null];
  if (!w.ConvertStringSidToSidW(sidString, out) || !out[0]) {
    throw win32Error(`ConvertStringSidToSidW(${sidString})`, w.GetLastError());
  }
  const sidPtr = out[0];
  try {
    return fn(sidPtr);
  } finally {
    w.LocalFree(sidPtr);
  }
}
