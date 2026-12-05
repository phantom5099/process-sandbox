import koffi from 'koffi';
import { ProcessSandboxError } from '../types.js';

export const SE_FILE_OBJECT = 1;
export const DACL_SECURITY_INFORMATION = 0x00000004;
export const LABEL_SECURITY_INFORMATION = 0x00000010;

export const GRANT_ACCESS = 1;
export const DENY_ACCESS = 3;

export const TRUSTEE_IS_SID = 0;
export const TRUSTEE_IS_UNKNOWN = 0;
export const NO_MULTIPLE_TRUSTEE = 0;

export const OBJECT_INHERIT_ACE = 0x1;
export const CONTAINER_INHERIT_ACE = 0x2;
export const NO_PROPAGATE_INHERIT_ACE = 0x4;

export const FILE_GENERIC_READ = 0x00120089;
export const FILE_GENERIC_WRITE = 0x00120116;
export const FILE_GENERIC_EXECUTE = 0x001200a0;
export const DELETE = 0x00010000;
export const FILE_DELETE_CHILD = 0x00000040;
export const FILE_ALL_WRITE_ACCESS =
  FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE | FILE_DELETE_CHILD;

export const TOKEN_ASSIGN_PRIMARY = 0x0001;
export const TOKEN_DUPLICATE = 0x0002;
export const TOKEN_QUERY = 0x0008;
export const TOKEN_ADJUST_DEFAULT = 0x0080;
export const TOKEN_ADJUST_GROUPS = 0x0040;

export const DISABLE_MAX_PRIVILEGE = 0x1;
export const LUA_TOKEN = 0x4;
export const WRITE_RESTRICTED = 0x8;

export const TokenIntegrityLevel = 25;
export const TokenLogonSid = 28;
export const SE_GROUP_INTEGRITY = 0x00000020;

export const SDDL_REVISION_1 = 1;

export const STARTF_USESHOWWINDOW = 0x00000001;
export const STARTF_USESTDHANDLES = 0x00000100;
export const SW_HIDE = 0;
export const CREATE_UNICODE_ENVIRONMENT = 0x00000400;
export const CREATE_SUSPENDED = 0x00000004;
export const HANDLE_FLAG_INHERIT = 0x00000001;

export const STD_INPUT_HANDLE = -10;
export const STD_OUTPUT_HANDLE = -11;
export const STD_ERROR_HANDLE = -12;

export const INFINITE = 0xffffffff;
export const WAIT_OBJECT_0 = 0x00000000;
export const STILL_ACTIVE = 259;

export const JobObjectExtendedLimitInformation = 9;
export const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;

export const WORLD_SID = 'S-1-1-0';
export const LOW_INTEGRITY_SID = 'S-1-16-4096';
export const LOW_MANDATORY_LABEL_SDDL = 'S:(ML;OICI;NW;;;LW)';

export interface Win32Bindings {
  readonly SID_AND_ATTRIBUTES: koffi.IKoffiCType;
  readonly TOKEN_GROUPS_HEAD: koffi.IKoffiCType;
  readonly TOKEN_MANDATORY_LABEL: koffi.IKoffiCType;
  readonly TRUSTEE_W: koffi.IKoffiCType;
  readonly EXPLICIT_ACCESS_W: koffi.IKoffiCType;
  readonly STARTUPINFOW: koffi.IKoffiCType;
  readonly PROCESS_INFORMATION: koffi.IKoffiCType;
  readonly JOBOBJECT_EXTENDED_LIMIT_INFORMATION: koffi.IKoffiCType;

  GetLastError: () => number;
  GetCurrentProcess: () => unknown;
  CloseHandle: (handle: unknown) => number;
  LocalFree: (ptr: unknown) => unknown;
  GetStdHandle: (nStdHandle: number) => unknown;
  SetHandleInformation: (hObject: unknown, dwMask: number, dwFlags: number) => number;
  WaitForSingleObject: (hHandle: unknown, dwMilliseconds: number) => number;
  GetExitCodeProcess: (hProcess: unknown, lpExitCode: Uint32Array) => number;
  TerminateProcess: (hProcess: unknown, uExitCode: number) => number;
  ResumeThread: (hThread: unknown) => number;
  CreateJobObjectW: (lpJobAttributes: unknown, lpName: string | null) => unknown;
  SetInformationJobObject: (
    hJob: unknown,
    infoClass: number,
    lpInfo: unknown,
    cbInfoLength: number
  ) => number;
  AssignProcessToJobObject: (hJob: unknown, hProcess: unknown) => number;

  OpenProcessToken: (ProcessHandle: unknown, DesiredAccess: number, TokenHandle: unknown[]) => number;
  CreateRestrictedToken: (
    ExistingTokenHandle: unknown,
    Flags: number,
    DisableSidCount: number,
    SidsToDisable: unknown,
    DeletePrivilegeCount: number,
    PrivilegesToDelete: unknown,
    RestrictedSidCount: number,
    SidsToRestrict: unknown,
    NewTokenHandle: unknown[]
  ) => number;
  GetTokenInformation: (
    TokenHandle: unknown,
    TokenInformationClass: number,
    TokenInformation: Buffer | null,
    TokenInformationLength: number,
    ReturnLength: Uint32Array
  ) => number;
  SetTokenInformation: (
    TokenHandle: unknown,
    TokenInformationClass: number,
    TokenInformation: unknown,
    TokenInformationLength: number
  ) => number;
  ConvertStringSidToSidW: (StringSid: string, Sid: unknown[]) => number;
  ConvertSidToStringSidW: (Sid: unknown, StringSid: unknown[]) => number;
  ConvertStringSecurityDescriptorToSecurityDescriptorW: (
    StringSecurityDescriptor: string,
    StringSDRevision: number,
    SecurityDescriptor: unknown[],
    SecurityDescriptorSize: Uint32Array | null
  ) => number;
  GetSecurityDescriptorSacl: (
    pSecurityDescriptor: unknown,
    lpbSaclPresent: Int32Array,
    pSacl: unknown[],
    lpbSaclDefaulted: Int32Array
  ) => number;
  GetNamedSecurityInfoW: (
    pObjectName: string,
    ObjectType: number,
    SecurityInfo: number,
    ppsidOwner: unknown,
    ppsidGroup: unknown,
    ppDacl: unknown[] | null,
    ppSacl: unknown[] | null,
    ppSecurityDescriptor: unknown[]
  ) => number;
  SetEntriesInAclW: (
    cCountOfExplicitEntries: number,
    pListOfExplicitEntries: unknown,
    OldAcl: unknown,
    NewAcl: unknown[]
  ) => number;
  SetNamedSecurityInfoW: (
    pObjectName: string,
    ObjectType: number,
    SecurityInfo: number,
    psidOwner: unknown,
    psidGroup: unknown,
    pDacl: unknown,
    pSacl: unknown
  ) => number;
  CreateProcessAsUserW: (
    hToken: unknown,
    lpApplicationName: string | null,
    lpCommandLine: Buffer,
    lpProcessAttributes: unknown,
    lpThreadAttributes: unknown,
    bInheritHandles: number,
    dwCreationFlags: number,
    lpEnvironment: Buffer | null,
    lpCurrentDirectory: string | null,
    lpStartupInfo: unknown,
    lpProcessInformation: unknown
  ) => number;
}

let cached: Win32Bindings | null = null;

export function loadWin32(): Win32Bindings {
  if (cached) return cached;
  if (process.platform !== 'win32') {
    throw new ProcessSandboxError('SANDBOX_UNAVAILABLE', 'Win32 bindings require Windows');
  }

  const kernel32 = koffi.load('kernel32.dll');
  const advapi32 = koffi.load('advapi32.dll');

  const SID_AND_ATTRIBUTES = koffi.struct('SID_AND_ATTRIBUTES', {
    Sid: 'void *',
    Attributes: 'uint32',
  });

  const TOKEN_GROUPS_HEAD = koffi.struct('TOKEN_GROUPS_HEAD', {
    GroupCount: 'uint32',
    FirstGroup: SID_AND_ATTRIBUTES,
  });

  const TOKEN_MANDATORY_LABEL = koffi.struct('TOKEN_MANDATORY_LABEL', {
    Label: SID_AND_ATTRIBUTES,
  });

  const TRUSTEE_W = koffi.struct('TRUSTEE_W', {
    pMultipleTrustee: 'void *',
    MultipleTrusteeOperation: 'int32',
    TrusteeForm: 'int32',
    TrusteeType: 'int32',
    ptstrName: 'void *',
  });

  const EXPLICIT_ACCESS_W = koffi.struct('EXPLICIT_ACCESS_W', {
    grfAccessPermissions: 'uint32',
    grfAccessMode: 'int32',
    grfInheritance: 'uint32',
    Trustee: TRUSTEE_W,
  });

  const STARTUPINFOW = koffi.struct('STARTUPINFOW', {
    cb: 'uint32',
    lpReserved: 'void *',
    lpDesktop: 'void *',
    lpTitle: 'void *',
    dwX: 'uint32',
    dwY: 'uint32',
    dwXSize: 'uint32',
    dwYSize: 'uint32',
    dwXCountChars: 'uint32',
    dwYCountChars: 'uint32',
    dwFillAttribute: 'uint32',
    dwFlags: 'uint32',
    wShowWindow: 'uint16',
    cbReserved2: 'uint16',
    lpReserved2: 'void *',
    hStdInput: 'void *',
    hStdOutput: 'void *',
    hStdError: 'void *',
  });

  const PROCESS_INFORMATION = koffi.struct('PROCESS_INFORMATION', {
    hProcess: 'void *',
    hThread: 'void *',
    dwProcessId: 'uint32',
    dwThreadId: 'uint32',
  });

  const JOBOBJECT_BASIC_LIMIT_INFORMATION = koffi.struct('JOBOBJECT_BASIC_LIMIT_INFORMATION', {
    PerProcessUserTimeLimit: 'int64',
    PerJobUserTimeLimit: 'int64',
    LimitFlags: 'uint32',
    MinimumWorkingSetSize: 'uintptr_t',
    MaximumWorkingSetSize: 'uintptr_t',
    ActiveProcessLimit: 'uint32',
    Affinity: 'uintptr_t',
    PriorityClass: 'uint32',
    SchedulingClass: 'uint32',
  });

  const IO_COUNTERS = koffi.struct('IO_COUNTERS', {
    ReadOperationCount: 'uint64',
    WriteOperationCount: 'uint64',
    OtherOperationCount: 'uint64',
    ReadTransferCount: 'uint64',
    WriteTransferCount: 'uint64',
    OtherTransferCount: 'uint64',
  });

  const JOBOBJECT_EXTENDED_LIMIT_INFORMATION = koffi.struct('JOBOBJECT_EXTENDED_LIMIT_INFORMATION', {
    BasicLimitInformation: JOBOBJECT_BASIC_LIMIT_INFORMATION,
    IoInfo: IO_COUNTERS,
    ProcessMemoryLimit: 'uintptr_t',
    JobMemoryLimit: 'uintptr_t',
    PeakProcessMemoryUsed: 'uintptr_t',
    PeakJobMemoryUsed: 'uintptr_t',
  });

  cached = {
    SID_AND_ATTRIBUTES,
    TOKEN_GROUPS_HEAD,
    TOKEN_MANDATORY_LABEL,
    TRUSTEE_W,
    EXPLICIT_ACCESS_W,
    STARTUPINFOW,
    PROCESS_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION,

    GetLastError: kernel32.func('uint32 __stdcall GetLastError()'),
    GetCurrentProcess: kernel32.func('void * __stdcall GetCurrentProcess()'),
    CloseHandle: kernel32.func('int __stdcall CloseHandle(void *hObject)'),
    LocalFree: kernel32.func('void * __stdcall LocalFree(void *hMem)'),
    GetStdHandle: kernel32.func('void * __stdcall GetStdHandle(int32 nStdHandle)'),
    SetHandleInformation: kernel32.func(
      'int __stdcall SetHandleInformation(void *hObject, uint32 dwMask, uint32 dwFlags)'
    ),
    WaitForSingleObject: kernel32.func(
      'uint32 __stdcall WaitForSingleObject(void *hHandle, uint32 dwMilliseconds)'
    ),
    GetExitCodeProcess: kernel32.func(
      'int __stdcall GetExitCodeProcess(void *hProcess, _Out_ uint32 *lpExitCode)'
    ),
    TerminateProcess: kernel32.func(
      'int __stdcall TerminateProcess(void *hProcess, uint32 uExitCode)'
    ),
    ResumeThread: kernel32.func('uint32 __stdcall ResumeThread(void *hThread)'),
    CreateJobObjectW: kernel32.func(
      'void * __stdcall CreateJobObjectW(void *lpJobAttributes, str16 lpName)'
    ),
    SetInformationJobObject: kernel32.func(
      'int __stdcall SetInformationJobObject(void *hJob, int32 JobObjectInformationClass, JOBOBJECT_EXTENDED_LIMIT_INFORMATION *lpJobObjectInformation, uint32 cbJobObjectInformationLength)'
    ),
    AssignProcessToJobObject: kernel32.func(
      'int __stdcall AssignProcessToJobObject(void *hJob, void *hProcess)'
    ),

    OpenProcessToken: advapi32.func(
      'int __stdcall OpenProcessToken(void *ProcessHandle, uint32 DesiredAccess, _Out_ void **TokenHandle)'
    ),
    CreateRestrictedToken: advapi32.func(
      'int __stdcall CreateRestrictedToken(void *ExistingTokenHandle, uint32 Flags, uint32 DisableSidCount, SID_AND_ATTRIBUTES *SidsToDisable, uint32 DeletePrivilegeCount, void *PrivilegesToDelete, uint32 RestrictedSidCount, SID_AND_ATTRIBUTES *SidsToRestrict, _Out_ void **NewTokenHandle)'
    ),
    GetTokenInformation: advapi32.func(
      'int __stdcall GetTokenInformation(void *TokenHandle, int32 TokenInformationClass, void *TokenInformation, uint32 TokenInformationLength, _Out_ uint32 *ReturnLength)'
    ),
    SetTokenInformation: advapi32.func(
      'int __stdcall SetTokenInformation(void *TokenHandle, int32 TokenInformationClass, TOKEN_MANDATORY_LABEL *TokenInformation, uint32 TokenInformationLength)'
    ),
    ConvertStringSidToSidW: advapi32.func(
      'int __stdcall ConvertStringSidToSidW(str16 StringSid, _Out_ void **Sid)'
    ),
    ConvertSidToStringSidW: advapi32.func(
      'int __stdcall ConvertSidToStringSidW(void *Sid, _Out_ void **StringSid)'
    ),
    ConvertStringSecurityDescriptorToSecurityDescriptorW: advapi32.func(
      'int __stdcall ConvertStringSecurityDescriptorToSecurityDescriptorW(str16 StringSecurityDescriptor, uint32 StringSDRevision, _Out_ void **SecurityDescriptor, _Out_ uint32 *SecurityDescriptorSize)'
    ),
    GetSecurityDescriptorSacl: advapi32.func(
      'int __stdcall GetSecurityDescriptorSacl(void *pSecurityDescriptor, _Out_ int *lpbSaclPresent, _Out_ void **pSacl, _Out_ int *lpbSaclDefaulted)'
    ),
    GetNamedSecurityInfoW: advapi32.func(
      'uint32 __stdcall GetNamedSecurityInfoW(str16 pObjectName, int32 ObjectType, uint32 SecurityInfo, _Out_ void **ppsidOwner, _Out_ void **ppsidGroup, _Out_ void **ppDacl, _Out_ void **ppSacl, _Out_ void **ppSecurityDescriptor)'
    ),
    SetEntriesInAclW: advapi32.func(
      'uint32 __stdcall SetEntriesInAclW(uint32 cCountOfExplicitEntries, EXPLICIT_ACCESS_W *pListOfExplicitEntries, void *OldAcl, _Out_ void **NewAcl)'
    ),
    SetNamedSecurityInfoW: advapi32.func(
      'uint32 __stdcall SetNamedSecurityInfoW(str16 pObjectName, int32 ObjectType, uint32 SecurityInfo, void *psidOwner, void *psidGroup, void *pDacl, void *pSacl)'
    ),
    CreateProcessAsUserW: advapi32.func(
      'int __stdcall CreateProcessAsUserW(void *hToken, str16 lpApplicationName, uint16 *lpCommandLine, void *lpProcessAttributes, void *lpThreadAttributes, int bInheritHandles, uint32 dwCreationFlags, uint16 *lpEnvironment, str16 lpCurrentDirectory, STARTUPINFOW *lpStartupInfo, _Out_ PROCESS_INFORMATION *lpProcessInformation)'
    ),
  };

  return cached;
}

export function win32Error(operation: string, code: number): ProcessSandboxError {
  return new ProcessSandboxError(
    'SANDBOX_PREPARATION_FAILED',
    `Windows sandbox ${operation} failed (Win32 error ${code})`,
    { win32ErrorCode: code }
  );
}
