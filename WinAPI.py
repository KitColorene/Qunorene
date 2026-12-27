"""Qunorene 0.21 Win32 standard-library bindings.

This module deliberately talks to Windows DLLs through ctypes instead of using
Python's os/subprocess/pathlib implementations. It is an interpreter adapter;
standalone native executables use Compile.py's native lowering, not this file.
"""
from __future__ import annotations

import ctypes
import ntpath
from ctypes import wintypes

if not hasattr(ctypes, "WinDLL"):
    raise OSError("Qunorene WinAPI standard library requires Windows")

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
shell32 = ctypes.WinDLL("shell32", use_last_error=True)

INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF
FILE_ATTRIBUTE_DIRECTORY = 0x10
FILE_ATTRIBUTE_NORMAL = 0x80
ERROR_FILE_NOT_FOUND = 2
ERROR_NO_MORE_FILES = 18
WAIT_OBJECT_0 = 0
INFINITE = 0xFFFFFFFF


def _check_bool(ok, operation):
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error(), operation)
    return ok


def _path(value):
    return str(value)


# Explicit prototypes are important on x64 too: they prevent pointer truncation.
kernel32.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
kernel32.GetFileAttributesW.restype = wintypes.DWORD
kernel32.CreateDirectoryW.argtypes = [wintypes.LPCWSTR, wintypes.LPVOID]
kernel32.CreateDirectoryW.restype = wintypes.BOOL
kernel32.DeleteFileW.argtypes = [wintypes.LPCWSTR]
kernel32.DeleteFileW.restype = wintypes.BOOL
kernel32.RemoveDirectoryW.argtypes = [wintypes.LPCWSTR]
kernel32.RemoveDirectoryW.restype = wintypes.BOOL
kernel32.MoveFileW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
kernel32.MoveFileW.restype = wintypes.BOOL
kernel32.SetCurrentDirectoryW.argtypes = [wintypes.LPCWSTR]
kernel32.SetCurrentDirectoryW.restype = wintypes.BOOL
kernel32.GetCurrentDirectoryW.argtypes = [wintypes.DWORD, wintypes.LPWSTR]
kernel32.GetCurrentDirectoryW.restype = wintypes.DWORD
kernel32.GetFullPathNameW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.LPWSTR)]
kernel32.GetFullPathNameW.restype = wintypes.DWORD
kernel32.GetEnvironmentVariableW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
kernel32.GetEnvironmentVariableW.restype = wintypes.DWORD
kernel32.SetEnvironmentVariableW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
kernel32.SetEnvironmentVariableW.restype = wintypes.BOOL

class WIN32_FIND_DATAW(ctypes.Structure):
    _fields_ = [
        ("dwFileAttributes", wintypes.DWORD),
        ("ftCreationTime", ctypes.c_ubyte * 8),
        ("ftLastAccessTime", ctypes.c_ubyte * 8),
        ("ftLastWriteTime", ctypes.c_ubyte * 8),
        ("nFileSizeHigh", wintypes.DWORD),
        ("nFileSizeLow", wintypes.DWORD),
        ("dwReserved0", wintypes.DWORD),
        ("dwReserved1", wintypes.DWORD),
        ("cFileName", wintypes.WCHAR * 260),
        ("cAlternateFileName", wintypes.WCHAR * 14),
    ]

kernel32.FindFirstFileW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(WIN32_FIND_DATAW)]
kernel32.FindFirstFileW.restype = wintypes.HANDLE
kernel32.FindNextFileW.argtypes = [wintypes.HANDLE, ctypes.POINTER(WIN32_FIND_DATAW)]
kernel32.FindNextFileW.restype = wintypes.BOOL
kernel32.FindClose.argtypes = [wintypes.HANDLE]
kernel32.FindClose.restype = wintypes.BOOL

class WIN32_FILE_ATTRIBUTE_DATA(ctypes.Structure):
    _fields_ = [
        ("dwFileAttributes", wintypes.DWORD),
        ("ftCreationTime", ctypes.c_ubyte * 8),
        ("ftLastAccessTime", ctypes.c_ubyte * 8),
        ("ftLastWriteTime", ctypes.c_ubyte * 8),
        ("nFileSizeHigh", wintypes.DWORD),
        ("nFileSizeLow", wintypes.DWORD),
    ]

kernel32.GetFileAttributesExW.argtypes = [wintypes.LPCWSTR, wintypes.INT, ctypes.POINTER(WIN32_FILE_ATTRIBUTE_DATA)]
kernel32.GetFileAttributesExW.restype = wintypes.BOOL

# CreateProcessW declarations.
class STARTUPINFOW(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("lpReserved", wintypes.LPWSTR), ("lpDesktop", wintypes.LPWSTR),
                ("lpTitle", wintypes.LPWSTR), ("dwX", wintypes.DWORD), ("dwY", wintypes.DWORD),
                ("dwXSize", wintypes.DWORD), ("dwYSize", wintypes.DWORD), ("dwXCountChars", wintypes.DWORD),
                ("dwYCountChars", wintypes.DWORD), ("dwFillAttribute", wintypes.DWORD), ("dwFlags", wintypes.DWORD),
                ("wShowWindow", wintypes.WORD), ("cbReserved2", wintypes.WORD), ("lpReserved2", ctypes.POINTER(ctypes.c_ubyte)),
                ("hStdInput", wintypes.HANDLE), ("hStdOutput", wintypes.HANDLE), ("hStdError", wintypes.HANDLE)]
class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [("hProcess", wintypes.HANDLE), ("hThread", wintypes.HANDLE),
                ("dwProcessId", wintypes.DWORD), ("dwThreadId", wintypes.DWORD)]
kernel32.CreateProcessW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.LPVOID, wintypes.LPVOID,
                                    wintypes.BOOL, wintypes.DWORD, wintypes.LPVOID, wintypes.LPCWSTR,
                                    ctypes.POINTER(STARTUPINFOW), ctypes.POINTER(PROCESS_INFORMATION)]
kernel32.CreateProcessW.restype = wintypes.BOOL
kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
kernel32.WaitForSingleObject.restype = wintypes.DWORD
kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
kernel32.GetExitCodeProcess.restype = wintypes.BOOL
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL


def exists(path):
    return kernel32.GetFileAttributesW(_path(path)) != INVALID_FILE_ATTRIBUTES

def isdir(path):
    attrs = kernel32.GetFileAttributesW(_path(path))
    return attrs != INVALID_FILE_ATTRIBUTES and bool(attrs & FILE_ATTRIBUTE_DIRECTORY)

def isfile(path):
    attrs = kernel32.GetFileAttributesW(_path(path))
    return attrs != INVALID_FILE_ATTRIBUTES and not bool(attrs & FILE_ATTRIBUTE_DIRECTORY)

def mkdir(path):
    return _check_bool(kernel32.CreateDirectoryW(_path(path), None), "CreateDirectoryW")

def makedirs(path):
    path = ntpath.normpath(_path(path))
    drive, tail = ntpath.splitdrive(path)
    current = drive + ("\\" if tail.startswith("\\") else "")
    for part in [p for p in tail.split("\\") if p]:
        current = ntpath.join(current, part) if current else part
        if not exists(current):
            try: mkdir(current)
            except OSError:
                if not isdir(current): raise
    return None

def remove(path):
    return _check_bool(kernel32.DeleteFileW(_path(path)), "DeleteFileW")

def rmdir(path):
    return _check_bool(kernel32.RemoveDirectoryW(_path(path)), "RemoveDirectoryW")

def rename(src, dst):
    return _check_bool(kernel32.MoveFileW(_path(src), _path(dst)), "MoveFileW")

def getcwd():
    size = kernel32.GetCurrentDirectoryW(0, None)
    if not size: raise ctypes.WinError(ctypes.get_last_error())
    buf = ctypes.create_unicode_buffer(size)
    if not kernel32.GetCurrentDirectoryW(size, buf): raise ctypes.WinError(ctypes.get_last_error())
    return buf.value

def chdir(path):
    return _check_bool(kernel32.SetCurrentDirectoryW(_path(path)), "SetCurrentDirectoryW")

def abspath(path):
    size = kernel32.GetFullPathNameW(_path(path), 0, None, None)
    if not size: raise ctypes.WinError(ctypes.get_last_error())
    buf = ctypes.create_unicode_buffer(size + 1)
    if not kernel32.GetFullPathNameW(_path(path), len(buf), buf, None): raise ctypes.WinError(ctypes.get_last_error())
    return buf.value

def getsize(path):
    data = WIN32_FILE_ATTRIBUTE_DATA()
    _check_bool(kernel32.GetFileAttributesExW(_path(path), 0, ctypes.byref(data)), "GetFileAttributesExW")
    return (int(data.nFileSizeHigh) << 32) | int(data.nFileSizeLow)

def listdir(path="."):
    pattern = ntpath.join(_path(path), "*")
    data = WIN32_FIND_DATAW()
    handle = kernel32.FindFirstFileW(pattern, ctypes.byref(data))
    if handle == wintypes.HANDLE(-1).value:
        err = ctypes.get_last_error()
        if err == ERROR_FILE_NOT_FOUND: return []
        raise ctypes.WinError(err)
    result = []
    try:
        while True:
            name = data.cFileName
            if name not in (".", ".."): result.append(name)
            if not kernel32.FindNextFileW(handle, ctypes.byref(data)):
                err = ctypes.get_last_error()
                if err != ERROR_NO_MORE_FILES: raise ctypes.WinError(err)
                break
    finally:
        kernel32.FindClose(handle)
    return result

def walk(path):
    root = _path(path)
    dirs, files = [], []
    for name in listdir(root):
        full = ntpath.join(root, name)
        (dirs if isdir(full) else files).append(name)
    yield root, dirs, files
    for name in dirs:
        yield from walk(ntpath.join(root, name))

def getenv(name, default=""):
    size = kernel32.GetEnvironmentVariableW(str(name), None, 0)
    if not size: return default
    buf = ctypes.create_unicode_buffer(size)
    if not kernel32.GetEnvironmentVariableW(str(name), buf, size): return default
    return buf.value

def putenv(name, value):
    return _check_bool(kernel32.SetEnvironmentVariableW(str(name), str(value)), "SetEnvironmentVariableW")

def system(command):
    # Match os.system's shell-command behavior using the Windows command
    # processor, rather than CreateProcessW's direct executable mode.
    env_size = kernel32.GetEnvironmentVariableW("COMSPEC", None, 0)
    env_buf = ctypes.create_unicode_buffer(env_size or 32768)
    if env_size:
        kernel32.GetEnvironmentVariableW("COMSPEC", env_buf, len(env_buf))
    comspec = env_buf.value or "cmd.exe"
    command_line = f'"{comspec}" /d /s /c "{str(command)}"'
    cmd = ctypes.create_unicode_buffer(command_line)
    startup = STARTUPINFOW(); startup.cb = ctypes.sizeof(startup)
    process = PROCESS_INFORMATION()
    _check_bool(kernel32.CreateProcessW(None, cmd, None, None, False, 0, None, None,
                                        ctypes.byref(startup), ctypes.byref(process)), "CreateProcessW")
    try:
        if kernel32.WaitForSingleObject(process.hProcess, INFINITE) != WAIT_OBJECT_0:
            raise ctypes.WinError(ctypes.get_last_error(), "WaitForSingleObject")
        code = wintypes.DWORD()
        _check_bool(kernel32.GetExitCodeProcess(process.hProcess, ctypes.byref(code)), "GetExitCodeProcess")
        return int(code.value)
    finally:
        kernel32.CloseHandle(process.hThread)
        kernel32.CloseHandle(process.hProcess)


def walk_list(path):
    return list(walk(path))

def os_exports():
    return {"system": system, "listdir": listdir, "exists": exists, "isfile": isfile,
            "isdir": isdir, "mkdir": mkdir, "makedirs": makedirs, "remove": remove,
            "rmdir": rmdir, "rename": rename, "getcwd": getcwd, "chdir": chdir,
            "getsize": getsize, "abspath": abspath, "basename": ntpath.basename,
            "dirname": ntpath.dirname, "join": ntpath.join, "getenv": getenv,
            "putenv": putenv, "walk": walk_list}
