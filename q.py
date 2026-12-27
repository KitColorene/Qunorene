"""Qunorene 0.25.12 interpreter. Parser/AST are shared with Compile.py."""
from __future__ import annotations

import importlib
import os as _host_os
import sys
from pathlib import Path
from dataclasses import dataclass, field
from typing import Any
from contextvars import ContextVar

import Compile

VERSION = "0.25.12"
_CURRENT_CALL_NODE = ContextVar("q_current_call_node", default=None)

class QError(Exception):
    """Base class for user-facing Q errors."""

class QRuntimeError(QError):
    pass

class QReturn(Exception):
    def __init__(self, value=None):
        self.value = value

class QExit(Exception):
    def __init__(self, code=0):
        self.code = int(code) if isinstance(code, (int, bool)) else 0

class QBreak(Exception):
    pass

class QContinue(Exception):
    pass


class QResource:
    """Interpreter-side resource reference: path-like for file APIs, ID-like for resource APIs."""
    __slots__ = ("resource_id", "path")

    def __init__(self, resource_id, path):
        self.resource_id = int(resource_id)
        self.path = str(path)

    def __str__(self):
        return self.path

    def __repr__(self):
        return f"<resource {self.resource_id}: {self.path}>"


class QTypedList(list):
    """List with an explicit Qunorene element-type contract."""
    def __init__(self, values=(), allowed_types=()):
        self.allowed_types = tuple(allowed_types)
        super().__init__()
        self.extend(values)

    def _check(self, value):
        actual = ("bool" if type(value) is bool else "int" if type(value) is int else
                  "float" if type(value) is float else "str" if type(value) is str else None)
        compatible = actual in self.allowed_types
        if actual in ("int", "float") and any(t in ("int", "float") for t in self.allowed_types):
            compatible = True
        if not compatible:
            expected = ", ".join(self.allowed_types)
            raise TypeError(f"列表只允许元素类型：{expected}；实际收到 {actual or type(value).__name__}")
        return value

    def append(self, value):
        super().append(self._check(value))

    def extend(self, values):
        checked = [self._check(v) for v in values]
        super().extend(checked)

    def insert(self, index, value):
        super().insert(index, self._check(value))

    def __setitem__(self, index, value):
        if isinstance(index, slice):
            super().__setitem__(index, [self._check(v) for v in value])
        else:
            super().__setitem__(index, self._check(value))

class QClass:
    """A Q class with inheritance, static storage, and virtual method lookup."""
    def __init__(self, name, runtime, parent=None):
        object.__setattr__(self, "name", name)
        object.__setattr__(self, "runtime", runtime)
        object.__setattr__(self, "parent", parent)
        object.__setattr__(self, "fields", [])
        object.__setattr__(self, "methods", {})
        object.__setattr__(self, "static_fields", {})
        object.__setattr__(self, "static_field_types", {})

    def is_subclass_of(self, other):
        current = self
        while current is not None:
            if current is other:
                return True
            current = current.parent
        return False

    def find_method(self, name):
        current = self
        while current is not None:
            if name in current.methods:
                return current, current.methods[name]
            current = current.parent
        return None

    def find_static_field(self, name):
        current = self
        while current is not None:
            if name in current.static_fields:
                return current
            current = current.parent
        return None

    def __call__(self, *args):
        # Required for attribute-based construction such as module.Type(...).
        return self.runtime.create_instance(self, list(args), Compile.QNode("class_call", self.name))

    def __getattr__(self, name):
        owner = self.find_static_field(name)
        if owner is not None:
            return owner.static_fields[name]
        found = self.find_method(name)
        if found is None:
            raise AttributeError(name)
        owner, method = found
        params, body, is_static, line, _override, return_type = method
        if not is_static:
            raise AttributeError(f"实例方法 {name} 需要通过对象调用")
        def invoke(*args):
            return self.runtime.invoke_method(owner, None, name, params, body, list(args), line, return_type)
        return invoke

    def __setattr__(self, name, value):
        if name.startswith("_") or name in {"name", "runtime", "parent", "fields", "methods", "static_fields", "static_field_types"}:
            raise AttributeError(f"类内部属性不可访问：{name}")
        owner = self.find_static_field(name)
        if owner is None:
            raise AttributeError(f"未声明静态字段：{name}")
        expected = owner.static_field_types[name]
        value = self.runtime.coerce_type(name, value, expected, Compile.QNode("static_assign", name))
        owner.static_fields[name] = value

    def __repr__(self):
        return f"<Q class {self.name}>"

class QInstance:
    def __getattribute__(self, name):
        if name in {"__repr__", "__str__", "__class__"}:
            return object.__getattribute__(self, name)
        if name.startswith("_"):
            raise AttributeError(name)
        return object.__getattribute__(self, name)

    def __init__(self, qclass):
        object.__setattr__(self, "_q_class", qclass)
        object.__setattr__(self, "_q_fields", {})
        object.__setattr__(self, "_q_field_types", {})

    def __getattr__(self, name):
        fields = object.__getattribute__(self, "_q_fields")
        if name in fields:
            return fields[name]
        qclass = object.__getattribute__(self, "_q_class")
        static_owner = qclass.find_static_field(name)
        if static_owner is not None:
            return static_owner.static_fields[name]
        found = qclass.find_method(name)
        if found is None:
            raise AttributeError(name)
        owner, method = found
        params, body, is_static, line, _override, return_type = method
        if is_static:
            return getattr(owner, name)
        def invoke(*args):
            return qclass.runtime.invoke_method(owner, self, name, params, body, list(args), line, return_type)
        return invoke

    def __setattr__(self, name, value):
        if name.startswith("_"):
            raise AttributeError(name)
        fields = object.__getattribute__(self, "_q_fields")
        types = object.__getattribute__(self, "_q_field_types")
        if name not in fields:
            raise AttributeError(f"未声明实例字段：{name}")
        expected = types[name]
        value = object.__getattribute__(self, "_q_class").runtime.coerce_type(
            name, value, expected, Compile.QNode("field_assign", name)
        )
        fields[name] = value

    def __repr__(self):
        qclass = object.__getattribute__(self, "_q_class")
        return f"<{qclass.name} instance>"


class QSuper:
    """Explicit parent-class dispatch; runtime references stay private to Q code."""
    def __init__(self, runtime, instance, owner):
        object.__setattr__(self, "_runtime", runtime)
        object.__setattr__(self, "_instance", instance)
        object.__setattr__(self, "_owner", owner)

    def __getattribute__(self, name):
        if name in {"__class__", "__repr__", "__str__"}:
            return object.__getattribute__(self, name)
        if name.startswith("_"):
            raise AttributeError(name)
        return object.__getattribute__(self, name)

    def __getattr__(self, name):
        owner = object.__getattribute__(self, "_owner")
        runtime = object.__getattribute__(self, "_runtime")
        instance = object.__getattribute__(self, "_instance")
        parent = owner.parent
        if parent is None:
            raise AttributeError("当前类没有父类")
        found = parent.find_method(name)
        if found is None:
            raise AttributeError(name)
        method_owner, method = found
        params, body, is_static, line, _override, return_type = method
        if is_static:
            return getattr(method_owner, name)
        return lambda *args: runtime.invoke_method(method_owner, instance, name, params, body, list(args), line, return_type)


class QModule:
    """A Q module exposes only non-static top-level functions."""
    def __init__(self, name: str, runtime: "QRuntime", path: Path, defaults=None):
        object.__setattr__(self, "_q_name", name)
        object.__setattr__(self, "_q_runtime", runtime)
        object.__setattr__(self, "_q_path", path)
        object.__setattr__(self, "_q_defaults", defaults or {})
        object.__setattr__(self, "_q_host_values", {})

    def __getattribute__(self, name: str):
        # Special methods needed by Python itself are resolved normally; all
        # other underscore-prefixed names remain private to Q code.
        if name in {"__repr__", "__str__", "__class__"}:
            return object.__getattribute__(self, name)
        if name.startswith("_"):
            raise AttributeError(name)
        host_values = object.__getattribute__(self, "_q_host_values")
        module_name = object.__getattribute__(self, "_q_name")
        if name in host_values and ((module_name == "sys" and name == "argv") or (module_name == "os" and name == "listdir")):
            return host_values[name]
        runtime = object.__getattribute__(self, "_q_runtime")
        entry = runtime.functions.get(name)
        if entry is not None:
            params, body, is_static, _override, _return_type = entry
            if is_static:
                raise AttributeError(f"{name} is private (static) in module {object.__getattribute__(self, '_q_name')}")
            module_name = object.__getattribute__(self, "_q_name")
            defaults = object.__getattribute__(self, "_q_defaults").get(name, ())
            def exported_function(*args):
                if defaults and len(args) < len(params):
                    required = len(params) - len(defaults)
                    if len(args) >= required:
                        args = tuple(args) + tuple(defaults[len(args) - required:])
                call_node = _CURRENT_CALL_NODE.get()
                node = Compile.QNode("module_call", (module_name, name), line=getattr(call_node, "line", 0))
                try:
                    return runtime.call(name, list(args), node)
                except QError as exc:
                    raise QRuntimeError(f"模块 {module_name} 的函数 {name} 调用失败：{exc}") from exc
            return exported_function
        if name in runtime.globals and not name.startswith("_"):
            return runtime.globals[name]
        qclass = runtime.classes.get(name)
        if qclass is not None:
            return qclass
        if name in host_values:
            return host_values[name]
        raise AttributeError(name)

    def __repr__(self):
        return f"<Q module {object.__getattribute__(self, '_q_name')!r}>"

@dataclass
class Scope:
    values: dict[str, Any]
    types: dict[str, type]
    globals: set[str]
    # Maps each local name to the exact AST declaration that introduced it.
    # A declaration node inside a loop is executed repeatedly at runtime, but
    # it still denotes one statically allocated local variable (same as native).
    declaration_nodes: dict[str, Any] = field(default_factory=dict)


class QStdModule:
    """Host-backed standard module facade. GUI/audio are Windows-only."""
    def __init__(self, name, values):
        self.__dict__["_q_name"] = name
        self.__dict__["_q_values"] = values
    def __getattr__(self, name):
        values = object.__getattribute__(self, "_q_values")
        if name not in values:
            raise AttributeError(name)
        return values[name]
    def __setattr__(self, name, value):
        raise AttributeError("标准库模块属性为只读")
    def __repr__(self):
        return f"<Qunorene standard module {self._q_name}>"

_Q_STRING_ARRAYS = {}
_Q_STRING_ARRAY_NEXT = [0x510000]

class _QStringArrayHandle(int):
    """Integer ABI handle with list-like conveniences for interpreter callers."""
    def __new__(cls, value): return int.__new__(cls, value)
    def _items(self): return _Q_STRING_ARRAYS[int(self)]["items"]
    def __iter__(self): return iter(self._items())
    def __len__(self): return len(self._items())
    def __getitem__(self, index): return self._items()[index]
    def __call__(self): return self
    def __contains__(self, value): return value in self._items()
    def __eq__(self, other):
        if isinstance(other, (list, tuple)): return self._items() == list(other)
        return int.__eq__(self, other)
    def __str__(self): return repr(self._items())
    __hash__ = int.__hash__

def _q_string_array_new(values=None, initial_capacity=4):
    handle = _Q_STRING_ARRAY_NEXT[0]
    _Q_STRING_ARRAY_NEXT[0] += 1
    items = list(values or ())
    _Q_STRING_ARRAYS[handle] = {"items": items, "capacity": max(4, int(initial_capacity), len(items))}
    return _QStringArrayHandle(handle)

def _q_string_array_state(handle):
    try: return _Q_STRING_ARRAYS[int(handle)]
    except (KeyError, TypeError, ValueError): raise ValueError("无效的字符串数组句柄")


def _stdlib_os():
    """Portable POSIX development adapter; Windows uses Libs/os.qu."""
    import os
    import subprocess
    def system(command):
        return subprocess.call(str(command), shell=True)
    def listdir(path="."): return _q_string_array_new(os.listdir(path))
    def exists(path): return os.path.exists(str(path))
    def isfile(path): return os.path.isfile(str(path))
    def isdir(path): return os.path.isdir(str(path))
    def mkdir(path): os.mkdir(str(path)); return True
    def makedirs(path): os.makedirs(str(path), exist_ok=True); return True
    def remove(path): os.remove(str(path)); return True
    def rmdir(path): os.rmdir(str(path)); return True
    def rename(src, dst): os.rename(str(src), str(dst)); return True
    def getcwd(): return os.getcwd()
    def chdir(path): os.chdir(str(path)); return True
    def getsize(path): return os.path.getsize(str(path))
    def abspath(path): return os.path.abspath(str(path))
    def basename(path): return os.path.basename(str(path))
    def dirname(path): return os.path.dirname(str(path))
    def join(a, b): return os.path.join(str(a), str(b))
    def getenv(name, default=""): return os.getenv(str(name), default)
    def putenv(name, value): os.environ[str(name)] = str(value); return True
    def walk(path): return [(r, ds, fs) for r, ds, fs in os.walk(str(path))]
    values = {k: v for k, v in {"system": system, "listdir": listdir, "exists": exists, "isfile": isfile, "isdir": isdir, "mkdir": mkdir, "makedirs": makedirs, "remove": remove, "rmdir": rmdir, "rename": rename, "getcwd": getcwd, "chdir": chdir, "getsize": getsize, "abspath": abspath, "basename": basename, "dirname": dirname, "join": join, "getenv": getenv, "putenv": putenv, "walk": walk}.items()}
    return QStdModule("os", values)

def _stdlib_file():
    """Portable interpreter adapter for the file.qu handle and byte-buffer API."""
    import os
    import itertools

    next_handle = itertools.count(1)
    files = {}
    buffers = {}
    last_error = [0]

    def get_file(handle):
        try:
            return files[int(handle)]
        except (KeyError, TypeError, ValueError):
            raise ValueError("无效的文件句柄")

    def open_file(path, mode="r"):
        try:
            normalized = str(mode)
            if "b" not in normalized:
                normalized += "b"
            stream = open(str(path), normalized)
            handle = next(next_handle)
            files[handle] = stream
            last_error[0] = 0
            return handle
        except (OSError, ValueError) as exc:
            last_error[0] = int(getattr(exc, "errno", 1) or 1)
            return 0

    def close(handle):
        try:
            stream = get_file(handle)
            stream.close()
            del files[int(handle)]
            return True
        except (OSError, ValueError):
            return False

    def flush(handle):
        try:
            get_file(handle).flush()
            return True
        except (OSError, ValueError):
            return False

    def tell(handle):
        try: return int(get_file(handle).tell())
        except (OSError, ValueError): return -1

    def seek(handle, offset, origin=0):
        try:
            stream = get_file(handle)
            stream.seek(int(offset), int(origin))
            return int(stream.tell())
        except (OSError, ValueError): return -1

    def size(handle):
        try:
            stream = get_file(handle)
            current = stream.tell()
            stream.seek(0, os.SEEK_END)
            result = int(stream.tell())
            stream.seek(current, os.SEEK_SET)
            return result
        except (OSError, ValueError): return -1

    def eof(handle):
        pos, length = tell(handle), size(handle)
        return pos < 0 or length < 0 or pos >= length

    def read_bytes(handle, count=-1):
        try:
            count = int(count)
            if count < -1: return 0
            data = get_file(handle).read(count)
            buffer = next(next_handle)
            buffers[buffer] = bytes(data)
            last_error[0] = 0
            return buffer
        except (OSError, ValueError, TypeError) as exc:
            last_error[0] = int(getattr(exc, "errno", 1) or 1)
            return 0

    def buffer_size(buffer):
        return len(buffers[int(buffer)]) if int(buffer) in buffers else -1

    def buffer_data(buffer):
        return buffers.get(int(buffer), b"")

    def buffer_free(buffer):
        return buffers.pop(int(buffer), None) is not None

    def buffer_text(buffer):
        try: return buffers[int(buffer)].decode("utf-8")
        except (KeyError, UnicodeDecodeError, ValueError): return ""

    def read_text(handle, count=-1):
        buffer = read_bytes(handle, count)
        if not buffer: return ""
        result = buffer_text(buffer)
        buffer_free(buffer)
        return result

    def write(handle, value):
        try:
            data = str(value).encode("utf-8")
            return int(get_file(handle).write(data))
        except (OSError, ValueError, TypeError): return -1

    def write_bytes(handle, data, count):
        try:
            count = int(count)
            if count < 0: return -1
            if isinstance(data, (bytes, bytearray, memoryview)):
                payload = bytes(data)[:int(count)]
            elif int(data) in buffers:
                payload = buffers[int(data)][:int(count)]
            else:
                return -1
            return int(get_file(handle).write(payload))
        except (OSError, ValueError, TypeError): return -1

    def write_buffer(handle, buffer):
        if int(buffer) not in buffers: return -1
        return write_bytes(handle, buffers[int(buffer)], len(buffers[int(buffer)]))

    def truncate(handle):
        try:
            stream = get_file(handle)
            stream.truncate()
            return True
        except (OSError, ValueError): return False

    return QStdModule("file", {
        "open": open_file, "close": close, "flush": flush,
        "tell": tell, "seek": seek, "size": size, "eof": eof,
        "read": read_text, "read_bytes": read_bytes,
        "buffer_size": buffer_size, "buffer_data": buffer_data,
        "buffer_free": buffer_free, "buffer_text": buffer_text,
        "write": write, "write_bytes": write_bytes,
        "write_buffer": write_buffer, "truncate": truncate,
        "last_error": lambda: last_error[0],
    })


def _stdlib_strarray():
    """Interpreter adapter for the native UTF-8 pointer-array ABI."""
    import ctypes
    def new(initial_capacity=4):
        initial_capacity = int(initial_capacity)
        if initial_capacity < 0 or initial_capacity > 134217727: return 0
        return _q_string_array_new(initial_capacity=initial_capacity)
    def get_list(handle): return _q_string_array_state(handle)["items"]
    def decode(value):
        if isinstance(value, str): return value
        if not value: return ""
        if _host_os.name == "nt": return ctypes.string_at(int(value)).decode("utf-8", errors="strict")
        return str(value)
    def ensure_capacity(handle):
        state = _q_string_array_state(handle)
        if len(state["items"]) >= state["capacity"]:
            state["capacity"] *= 2
    def append(handle, value):
        ensure_capacity(handle); get_list(handle).append(value); return True
    def append_ptr(handle, value):
        ensure_capacity(handle); get_list(handle).append(int(value)); return True
    def get(handle, index):
        values = get_list(handle); index = int(index)
        if index < 0 or index >= len(values): return ""
        return decode(values[index])
    def set_value(handle, index, value):
        values = get_list(handle); index = int(index)
        if index < 0 or index >= len(values): return False
        values[index] = value; return True
    def release(handle, owned=False):
        state = _Q_STRING_ARRAYS.pop(int(handle), None)
        if state is None: return False
        if owned and _host_os.name == "nt":
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]
            kernel32.VirtualFree.restype = ctypes.c_int
            for value in state["items"]:
                if isinstance(value, int) and value:
                    kernel32.VirtualFree(ctypes.c_void_p(value), 0, 0x8000)
        return True
    return QStdModule("strarray", {
        "new": new, "length": lambda h: len(get_list(h)) if int(h) in _Q_STRING_ARRAYS else -1,
        "capacity": lambda h: _q_string_array_state(h)["capacity"] if int(h) in _Q_STRING_ARRAYS else -1,
        "valid_index": lambda h, i: int(h) in _Q_STRING_ARRAYS and 0 <= int(i) < len(_Q_STRING_ARRAYS[int(h)]["items"]),
        "append": append, "append_ptr": append_ptr, "get": get,
        "set": set_value, "free": lambda h: release(h, False),
        "free_owned": lambda h: release(h, True),
    })


def _stdlib_sys(argv=None, program_path=None):
    """Portable adapter; argv[0] is the absolute path of the current Q source/executable."""
    import os
    import sys as _sys
    import platform
    from time import monotonic_ns
    arguments = list(_sys.argv[1:] if argv is None else argv)
    executable_path = str(Path(program_path).resolve()) if program_path else ""
    q_argv = [executable_path] + arguments
    values = {
        "argv": _q_string_array_new(q_argv),
        "executable": _sys.executable,
        "platform": _sys.platform,
        "version": _sys.version,
        "exit": lambda code=0: (_ for _ in ()).throw(QExit(code)),
        "getrecursionlimit": _sys.getrecursionlimit,
        "maxsize": _sys.maxsize,
        "machine": platform.machine,
        "process_id": os.getpid,
        "tick_count": lambda: monotonic_ns() // 1_000_000,
        "platform_name": lambda: _sys.platform,
        "version_string": lambda: _sys.version,
        "max_size": lambda: _sys.maxsize,
        "machine_name": platform.machine,
        "tick_count64": lambda: monotonic_ns() // 1_000_000,
        "command_line": lambda: " ".join(q_argv),
    }
    return QStdModule("sys", values)

def _stdlib_wdmem():
    import ctypes
    keepalive = []
    def address(value):
        value = int(value)
        if not value: raise ValueError("空指针不能解引用")
        return value
    def read_i32(p): return int(ctypes.cast(address(p), ctypes.POINTER(ctypes.c_int32))[0])
    def write_i32(p, v): ctypes.cast(address(p), ctypes.POINTER(ctypes.c_int32))[0] = int(v); return int(v)
    def read_i64(p): return int(ctypes.cast(address(p), ctypes.POINTER(ctypes.c_int64))[0])
    def write_i64(p, v): ctypes.cast(address(p), ctypes.POINTER(ctypes.c_int64))[0] = int(v); return int(v)
    def read_ptr(p): return int(ctypes.cast(address(p), ctypes.POINTER(ctypes.c_void_p))[0] or 0)
    def write_ptr(p, v): ctypes.cast(address(p), ctypes.POINTER(ctypes.c_void_p))[0] = ctypes.c_void_p(int(v)); return int(v)
    def read_cstr(p):
        value = read_ptr(p)
        return "" if not value else ctypes.string_at(value).decode("utf-8", errors="strict")
    def wide_string(value):
        # Keep UTF-16 storage alive for as long as native code may retain the pointer.
        text = str(value)
        buf = ctypes.create_unicode_buffer(text)
        keepalive.append(buf)
        return ctypes.addressof(buf)
    def write_cstr(p, value):
        data = str(value).encode("utf-8") + b"\x00"
        buf = ctypes.create_string_buffer(data)
        keepalive.append(buf)
        return write_ptr(p, ctypes.addressof(buf))
    return QStdModule("wdmem", {"read_i32":read_i32,"write_i32":write_i32,"read_i64":read_i64,
        "write_i64":write_i64,"read_ptr":read_ptr,"write_ptr":write_ptr,"read_cstr":read_cstr,"write_cstr":write_cstr,"wide_string":wide_string})


def _stdlib_wdcom():
    import ctypes
    factory = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)
    values = {}
    for kind in ("call", "call_hresult"):
        for count in range(9):
            def invoke(this, slot, *args, _count=count, _kind=kind):
                if len(args) != _count: raise TypeError(f"wdcom.{_kind}{_count} 参数数量错误")
                if not this: raise ValueError("COM 接口指针为空")
                vtable = ctypes.cast(int(this), ctypes.POINTER(ctypes.c_void_p))[0]
                if not vtable: raise ValueError("COM vtable 指针为空")
                target = ctypes.cast(vtable, ctypes.POINTER(ctypes.c_void_p))[int(slot)]
                if not target: raise ValueError("COM vtable 槽位为空")
                restype = ctypes.c_int32 if _kind == "call_hresult" else ctypes.c_int64
                prototype = factory(restype, ctypes.c_void_p, *([ctypes.c_int64] * _count))
                fn = prototype(target)
                return int(fn(ctypes.c_void_p(int(this)), *[int(x) for x in args]))
            values[f"{kind}{count}"] = invoke
    return QStdModule("wdcom", values)


def _stdlib_wdthread(runtime=None):
    """Create native Win32 callback thunks for Q functions in the interpreter.

    The returned addresses are backed by retained ctypes callback objects.  On
    Windows x64, WINFUNCTYPE matches the WNDPROC ABI used by the native backend.
    """
    import ctypes
    factory = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)
    retained = []
    callbacks = {}
    errors = []

    def address(function_name):
        if runtime is None:
            raise RuntimeError("wdthread.address 需要关联的 QRuntime")
        name = str(function_name)
        if name in callbacks:
            return int(ctypes.cast(callbacks[name], ctypes.c_void_p).value or 0)
        if name not in runtime.functions:
            raise RuntimeError(f"找不到 Q 回调函数：{name}")

        # LRESULT CALLBACK WNDPROC(HWND, UINT, WPARAM, LPARAM)
        prototype = factory(ctypes.c_ssize_t, ctypes.c_void_p, ctypes.c_uint32,
                            ctypes.c_size_t, ctypes.c_ssize_t)

        def dispatch(hwnd, message, wparam, lparam):
            # Keep a Python-side trace of the interpreter callback bridge. Q-level
            # logging cannot report exceptions raised before/inside runtime.call,
            # because ctypes must contain them at this native callback boundary.
            trace_event = int(message) in (0x100, 0x102, 0x87) and int(wparam) in (9, 13, 27, 32, 38, 40)
            def trace(line):
                if not trace_event:
                    return
                try:
                    with open("qide_callback_bridge.log", "a", encoding="utf-8") as stream:
                        stream.write(line + "\n")
                except BaseException:
                    pass
            args = [int(hwnd or 0), int(message), int(wparam), int(lparam)]
            trace(f"enter: function={name} hwnd={args[0]} msg={args[1]} wp={args[2]} lp={args[3]}")
            try:
                result = int(runtime.call(name, args, Compile.QNode("callback", name)))
                trace(f"return: function={name} msg={args[1]} wp={args[2]} result={result}")
                return result
            except BaseException as exc:
                # Exceptions must never unwind through a native Windows callback.
                errors.append((name, exc))
                try:
                    import traceback
                    with open("qide_callback_bridge.log", "a", encoding="utf-8") as stream:
                        stream.write(f"exception: function={name} msg={args[1]} wp={args[2]} type={type(exc).__name__} error={exc}\n")
                        stream.write(traceback.format_exc())
                        stream.write("\n")
                except BaseException:
                    pass
                return 0

        callback = prototype(dispatch)
        callbacks[name] = callback
        retained.append(callback)
        if hasattr(runtime, "native_callbacks"):
            runtime.native_callbacks.append(callback)
        return int(ctypes.cast(callback, ctypes.c_void_p).value or 0)

    def last_error():
        if not errors:
            return ""
        name, exc = errors[-1]
        return f"{name}: {exc}"

    return QStdModule("wdthread", {"address": address, "last_error": last_error})


STD_MODULES = {"file": _stdlib_file, "os": _stdlib_os, "sys": _stdlib_sys, "strarray": _stdlib_strarray, "wdmem": _stdlib_wdmem, "wdcom": _stdlib_wdcom, "wdthread": _stdlib_wdthread}



def _bind_wdimport_unavailable(block, runtime):
    """Install lazy Windows-only stubs for COM module imports on non-Windows hosts."""
    for declaration in block.children:
        fname, params, return_type = declaration.value
        dll_name = block.value
        symbol = getattr(declaration, "original_name", fname)
        def unavailable(*args, _dll=dll_name, _symbol=symbol, _name=fname):
            raise RuntimeError(f"{_name} 需要 Windows API {_dll}!{_symbol}，当前平台不支持")
        runtime.globals[fname] = unavailable


def _independent_winapi_callable(native, restype, argtypes, ctypes_module=None):
    """Create a per-declaration ctypes callable for a DLL export.

    ctypes.WinDLL caches function objects by (DLL, export name).  Reusing that
    object for multiple Q declarations with different signatures causes their
    argtypes/restype settings to overwrite one another.  A fresh prototype
    around the same address prevents cross-declaration signature corruption.
    """
    import ctypes as _ctypes
    c = ctypes_module or _ctypes
    factory = getattr(c, "WINFUNCTYPE", c.CFUNCTYPE)
    address = c.cast(native, c.c_void_p).value
    return factory(restype, *argtypes)(address)


def _bind_wdimport(block, runtime, node):
    import os
    if os.name != "nt":
        raise RuntimeError(f"wdimport {block.value!r} 仅支持 Windows")
    import ctypes
    dll = ctypes.WinDLL(block.value, use_last_error=True)
    arg_types = {"int": ctypes.c_int64, "bool": ctypes.c_bool,
                 "str": ctypes.c_wchar_p, "cstr": ctypes.c_char_p, "ptr": ctypes.c_void_p,
                 "handle": ctypes.c_void_p}
    result_types = {"int": ctypes.c_int64, "bool": ctypes.c_bool,
                    "void": None, "hresult": ctypes.c_int32, "ptr": ctypes.c_void_p,
                    "handle": ctypes.c_void_p, "cstr": ctypes.c_char_p,
                    "wstr": ctypes.c_wchar_p, "wstr_alloc": ctypes.c_void_p}
    for declaration in block.children:
        fname, params, return_type = declaration.value
        symbol = getattr(declaration, "original_name", fname)
        try:
            native = getattr(dll, symbol)
        except AttributeError as exc:
            raise RuntimeError(f"DLL {block.value} 不存在导出函数 {symbol}") from exc
        # ctypes caches DLL function objects by export name.  If two Q
        # declarations alias the same Win32 export with different signatures
        # (for example SendMessageW with LPARAM as int and as wchar_t*),
        # mutating native.argtypes on the shared object corrupts the earlier
        # declaration too.  Build an independent callable thunk per declaration.
        declared_argtypes = [arg_types[t] for t, _ in params]
        declared_restype = result_types[return_type]
        native = _independent_winapi_callable(native, declared_restype, declared_argtypes, ctypes)
        def invoke(*args, _native=native, _params=params, _ret=return_type, _name=fname):
            if len(args) != len(_params):
                raise TypeError(f"{_name}() 需要 {len(_params)} 个参数，实际得到 {len(args)} 个")
            converted = []
            for (typ, _), value in zip(_params, args):
                if typ == "str":
                    converted.append(None if value is None else str(value))
                elif typ == "cstr":
                    converted.append(None if value is None else str(value).encode("utf-8"))
                elif typ in ("ptr", "handle"):
                    converted.append(None if value is None or int(value) == 0 else ctypes.c_void_p(int(value)))
                elif typ == "bool":
                    converted.append(bool(value))
                else:
                    converted.append(int(value))
            result = _native(*converted)
            if _ret in ("ptr", "handle"):
                pointer = int(result or 0)
                # Normalize INVALID_HANDLE_VALUE / (void*)-1 to signed int64,
                # matching the native compiler's register representation.
                if pointer >= (1 << 63):
                    pointer -= (1 << 64)
                return pointer
            if _ret == "cstr":
                return "" if result is None else bytes(result).decode("utf-8", errors="strict")
            if _ret == "wstr":
                return "" if result is None else str(result)
            if _ret == "wstr_alloc":
                if not result:
                    return ""
                text = ctypes.wstring_at(result)
                free = ctypes.CDLL("msvcrt.dll").free
                free.argtypes = [ctypes.c_void_p]
                free.restype = None
                free(result)
                return text
            if _ret == "bool":
                return bool(result)
            return result
        runtime.globals[fname] = invoke

class QRuntime:
    BUILTINS = {"print", "input", "type", "float", "int", "str", "bool", "list", "len", "abs", "round", "min", "max"}
    SAFE_MODULES = {"random", "time", "json", "statistics"}
    TYPE_MAP = {"str": str, "int": int, "float": float, "bool": bool, "list": list}

    def __init__(self, base_dir=None, module_cache=None):
        self.globals: dict[str, Any] = {}
        self.global_types: dict[str, type] = {}
        self.functions: dict[str, tuple[list[str], list[Compile.QNode], bool]] = {}
        self.classes: dict[str, QClass] = {}
        self.modules: dict[str, Any] = {}
        self.base_dir = Path(base_dir or Path.cwd()).resolve()
        self.module_cache = module_cache if module_cache is not None else {}
        self.call_depth = 0
        self.max_call_depth = 500
        self.current_call_node = None
        self.program_argv = list(sys.argv[1:])
        self.program_path = ""
        self.resource_ids: dict[int, str] = {}
        # Native callback objects must remain alive until the OS no longer uses them.
        self.native_callbacks: list[Any] = []

    def error(self, node, message):
        line = getattr(node, "line", 0)
        prefix = f"第 {line} 行：" if line else ""
        raise QRuntimeError(prefix + message)

    def get_name(self, name, scope, node):
        if name in scope.values:
            return scope.values[name]
        if name in self.globals:
            return self.globals[name]
        if name in self.modules:
            return self.modules[name]
        if name in self.classes:
            return self.classes[name]
        self.error(node, f"未定义变量：{name}")

    def assign_name(self, name, value, scope, node):
        if name in scope.globals:
            if name not in self.globals:
                self.error(node, f"global 声明的变量尚未定义：{name}")
            value = self.check_type(name, value, self.global_types.get(name), node)
            self.globals[name] = value
        elif name in scope.values:
            declared_type = scope.types.get(name)
            if declared_type is None:
                self.error(node, f"变量 {name} 尚未声明类型；首次赋值必须写成类型声明，例如 int {name} = 1")
            value = self.check_type(name, value, declared_type, node)
            scope.values[name] = value
        elif scope.values is self.globals:
            self.error(node, f"变量 {name} 尚未声明；首次赋值必须写成类型声明，例如 int {name} = 1")
        else:
            self.error(node, f"局部变量 {name} 尚未声明；首次赋值必须写成类型声明，例如 int {name} = 1；如需修改全局变量，请先声明 global {name}")

    def resolve_type(self, type_name):
        if type_name in self.TYPE_MAP:
            return self.TYPE_MAP[type_name]
        if type_name in self.classes:
            return self.classes[type_name]
        if "." in type_name:
            module_name, class_name = type_name.rsplit(".", 1)
            module = self.modules.get(module_name)
            if module is not None:
                try:
                    candidate = getattr(module, class_name)
                except AttributeError:
                    return None
                if isinstance(candidate, QClass):
                    return candidate
        return None

    def is_instance_of(self, value, expected):
        if isinstance(expected, QClass):
            return isinstance(value, QInstance) and object.__getattribute__(value, "_q_class").is_subclass_of(expected)
        if expected is list:
            return isinstance(value, list)
        return type(value) is expected

    def coerce_type(self, name, value, expected, node):
        if isinstance(value, QResource):
            if expected is str:
                return value.path
            if expected is int:
                return value.resource_id
        self._validate_numeric(value, node)
        if expected is float and type(value) is int:
            return float(value)
        if expected is not None and not self.is_instance_of(value, expected):
            expected_name = expected.name if isinstance(expected, QClass) else expected.__name__
            actual_name = object.__getattribute__(value, "_q_class").name if isinstance(value, QInstance) else type(value).__name__
            self.error(node, f"{name} 的类型固定为 {expected_name}，不能赋值为 {actual_name}")
        return value

    def check_type(self, name, value, expected, node):
        return self.coerce_type(name, value, expected, node)

    def _validate_numeric(self, value, node):
        import math
        if isinstance(value, bool):
            return value
        limit = (1 << 63) - 1
        if isinstance(value, int):
            # Native x64 integer operations use two's-complement 64-bit registers.
            # Mirror that behavior instead of allowing Python's unbounded integers.
            return ((value + (1 << 63)) % (1 << 64)) - (1 << 63)
        if isinstance(value, float) and (not math.isfinite(value) or abs(value) > limit):
            self.error(node, "浮点数运算结果超出允许范围")
        return value

    def eval_expr(self, node, scope):
        kind, value = node.kind, node.value
        if kind == "literal":
            self._validate_numeric(value, node)
            return value
        if kind == "list":
            return [self.eval_expr(item, scope) for item in (node.children or [])]
        if kind == "index":
            target = self.eval_expr(node.children[0], scope)
            index = self.eval_expr(node.children[1], scope)
            if not isinstance(target, (list, tuple, str)):
                self.error(node, "索引操作要求 list、tuple 或 str")
            if type(index) is not int:
                self.error(node, "列表索引必须是 int")
            try:
                return target[index]
            except IndexError:
                self.error(node, f"列表索引越界：{index}")
        if kind == "name":
            if value == "super" and "self" in scope.values and "__q_owner__" in scope.values:
                return QSuper(self, scope.values["self"], scope.values["__q_owner__"])
            return self.get_name(value, scope, node)
        if kind == "unary":
            x = self.eval_expr(node.children[0], scope)
            try:
                if value in ("-", "+") and type(x) in (int, float):
                    return self._validate_numeric(-x if value == "-" else +x, node)
                if value in ("-", "+"):
                    self.error(node, f"一元运算 {value} 只支持 int/float，不支持 {type(x).__name__}")
                if value in ("!", "not"): return not x
            except Exception as exc:
                self.error(node, f"一元运算 {value} 失败：{exc}")
            self.error(node, f"未知一元运算符：{value}")
        if kind == "binary":
            a = self.eval_expr(node.children[0], scope)
            if value == "and":
                if type(a) is not bool:
                    self.error(node, f"逻辑运算 and 要求 bool，左侧实际为 {type(a).__name__}")
                if not a:
                    return False
                b = self.eval_expr(node.children[1], scope)
                if type(b) is not bool:
                    self.error(node, f"逻辑运算 and 要求 bool，右侧实际为 {type(b).__name__}")
                return b
            if value == "or":
                if type(a) is not bool:
                    self.error(node, f"逻辑运算 or 要求 bool，左侧实际为 {type(a).__name__}")
                if a:
                    return True
                b = self.eval_expr(node.children[1], scope)
                if type(b) is not bool:
                    self.error(node, f"逻辑运算 or 要求 bool，右侧实际为 {type(b).__name__}")
                return b
            b = self.eval_expr(node.children[1], scope)
            if value == "**" and type(a) is int and type(b) is int:
                def constant_int_expr(expr):
                    if expr.kind == "literal" and type(expr.value) is int: return expr.value
                    if expr.kind == "unary" and expr.value in ("+", "-"):
                        inner = constant_int_expr(expr.children[0])
                        if inner is not None: return inner if expr.value == "+" else -inner
                    if expr.kind == "binary" and expr.value in ("+", "-", "*", "/", "//", "%", "**"):
                        left = constant_int_expr(expr.children[0]); right = constant_int_expr(expr.children[1])
                        if left is None or right is None: return None
                        try:
                            if expr.value == "+": return left + right
                            if expr.value == "-": return left - right
                            if expr.value == "*": return left * right
                            if expr.value == "/":
                                if right == 0: return None
                                q = abs(left) // abs(right)
                                return -q if (left < 0) != (right < 0) else q
                            if expr.value == "//": return left // right
                            if expr.value == "%": return left % right
                            if expr.value == "**" and right >= 0: return left ** right
                        except Exception:
                            return None
                    return None
                known_exponent = constant_int_expr(node.children[1])
                if known_exponent is None or known_exponent < 0:
                    # Keep the statically inferred result type consistent with
                    # the native compiler when the exponent is not a known
                    # non-negative integer constant.
                    a, b = float(a), float(b)
            if value in ("+", "-", "*", "/", "//", "%", "**"):
                if type(a) not in (int, float) or type(b) not in (int, float):
                    if value == "+" and type(a) is type(b) is str:
                        pass
                    else:
                        self.error(node, f"运算符 {value} 只支持同类型数值或 str + str")
                elif type(a) is not type(b):
                    # Numeric promotion: mixed int/float arithmetic is evaluated as float.
                    if {type(a), type(b)} == {int, float}:
                        a, b = float(a), float(b)
                    else:
                        self.error(node, f"运算符 {value} 不支持 {type(a).__name__}/{type(b).__name__}")
            if value in ("<", ">", "<=", ">="):
                if type(a) is not type(b):
                    if {type(a), type(b)} == {int, float}:
                        a, b = float(a), float(b)
                    else:
                        self.error(node, f"比较运算符 {value} 不支持 {type(a).__name__}/{type(b).__name__}")
                if type(a) not in (int, float, str):
                    self.error(node, f"比较运算符 {value} 只支持 int/float/str")
            if value in ("==", "!=") and type(a) is not type(b):
                if {type(a), type(b)} == {int, float}:
                    a, b = float(a), float(b)
                else:
                    self.error(node, f"比较运算符 {value} 不允许比较不同类型：{type(a).__name__}/{type(b).__name__}")
            def divide_values():
                if type(a) is int and type(b) is int:
                    if b == 0:
                        raise ZeroDivisionError("整数除数为零")
                    quotient = abs(a) // abs(b)
                    return -quotient if (a < 0) != (b < 0) else quotient
                return a / b
            def floor_divide_values():
                if b == 0:
                    raise ZeroDivisionError("除数为零")
                return a // b
            def power_values():
                return a ** b
            ops = {
                "+": lambda: a + b, "-": lambda: a - b, "*": lambda: a * b,
                "/": divide_values, "//": floor_divide_values,
                "%": lambda: a % b, "**": power_values,
                "==": lambda: a == b, "!=": lambda: a != b,
                "<": lambda: a < b, ">": lambda: a > b,
                "<=": lambda: a <= b, ">=": lambda: a >= b,
                "in": lambda: a in b,
            }
            fn = ops.get(value)
            if fn is None:
                self.error(node, f"未知二元运算符：{value}")
            try:
                return self._validate_numeric(fn(), node)
            except QRuntimeError:
                raise
            except Exception as exc:
                self.error(node, f"运算 {value} 失败：{exc}")
        if kind == "attribute":
            obj = self.eval_expr(node.children[0], scope)
            if isinstance(obj, list):
                if value == "add":
                    return obj.append
                if value == "remove":
                    def remove_first(item):
                        try:
                            obj.remove(item)
                            return True
                        except ValueError:
                            return False
                    return remove_first
                if value in ("append", "pop"):
                    self.error(node, f"list 不支持 {value}()；添加元素请使用 add(值)，删除元素请使用 remove(值)")
            if isinstance(obj, QClass) and value in {"name", "runtime", "parent", "fields", "methods", "static_fields", "static_field_types"}:
                self.error(node, f"类内部属性不可访问：{value}")
            try:
                return getattr(obj, value)
            except AttributeError:
                self.error(node, f"对象没有属性：{value}")
        if kind == "call":
            callee = value[0]
            args = [self.eval_expr(x, scope) for x in value[1]]
            return self.call(callee, args, node, scope)
        if kind == "method_call":
            fn = self.eval_expr(node.children[0], scope)
            args = [self.eval_expr(x, scope) for x in value]
            if not callable(fn):
                self.error(node, "属性不是可调用函数")
            call_token = _CURRENT_CALL_NODE.set(node)
            try:
                return fn(*args)
            except (QError, QReturn, QExit):
                raise
            except Exception as exc:
                self.error(node, f"方法调用失败：{exc}")
            finally:
                _CURRENT_CALL_NODE.reset(call_token)
        self.error(node, f"暂不支持的表达式节点：{kind}")

    def bind_parameters(self, params, args, node, function_name):
        if len(params) != len(args):
            self.error(node, f"{function_name}() 需要 {len(params)} 个参数，实际得到 {len(args)} 个")
        values, types = {}, {}
        for spec, arg in zip(params, args):
            param_type, param_name = spec
            if param_type is None:
                values[param_name] = arg
                types[param_name] = type(arg)
            else:
                expected = self.resolve_type(param_type)
                if expected is None:
                    self.error(node, f"参数 {param_name} 使用了未知类型：{param_type}")
                values[param_name] = self.coerce_type(param_name, arg, expected, node)
                types[param_name] = expected
        return values, types

    def validate_return(self, value, return_type, node, function_name):
        if return_type is None:
            return value
        if return_type == "void":
            if value is not None:
                self.error(node, f"函数 {function_name} 声明返回 void，但实际返回了值")
            return None
        expected = self.resolve_type(return_type)
        if expected is None:
            self.error(node, f"函数 {function_name} 使用了未知返回类型：{return_type}")
        return self.coerce_type(f"{function_name}() 返回值", value, expected, node)

    def call(self, name, args, node, scope=None):
        builtins = {
            "input": input, "type": lambda x: object.__getattribute__(x, "_q_class").name if isinstance(x, QInstance) else type(x).__name__,
            "float": float, "int": int, "str": str, "bool": bool,
            "len": len, "abs": abs, "round": round, "min": min, "max": max,
            "print": lambda *xs: print(*xs),
        }
        if name in builtins:
            try:
                return builtins[name](*args)
            except Exception as exc:
                self.error(node, f"内置函数 {name}() 调用失败：{exc}")
        if name in self.classes:
            return self.create_instance(self.classes[name], args, node)
        candidate = self.globals.get(name)
        if callable(candidate):
            try:
                return candidate(*args)
            except Exception as exc:
                self.error(node, f"外部函数 {name}() 调用失败：{exc}")
        if scope is not None:
            candidate = scope.values.get(name, self.globals.get(name))
            if isinstance(candidate, QClass):
                return self.create_instance(candidate, args, node)
        if name not in self.functions:
            self.error(node, f"未定义函数：{name}")
        params, body, _static, _override, return_type = self.functions[name]
        values, types = self.bind_parameters(params, args, node, name)
        if self.call_depth >= self.max_call_depth:
            self.error(node, "函数递归层数超过限制")
        frame = Scope(values, types, set())
        self.call_depth += 1
        result = None
        try:
            self.execute(body, frame)
        except QReturn as ret:
            result = ret.value
        finally:
            self.call_depth -= 1
        return self.validate_return(result, return_type, node, name)

    def _contains_super_init(self, nodes):
        """Find super.init calls in any expression/statement position."""
        seen = set()
        def visit(value):
            if isinstance(value, Compile.QNode):
                ident = id(value)
                if ident in seen:
                    return False
                seen.add(ident)
                if value.kind == "method_call" and value.children:
                    callee = value.children[0]
                    if (callee.kind == "attribute" and callee.value == "init"
                            and callee.children and callee.children[0].kind == "name"
                            and callee.children[0].value == "super"):
                        return True
                return visit(value.value) or visit(value.children or [])
            if isinstance(value, (list, tuple)):
                return any(visit(item) for item in value)
            if isinstance(value, dict):
                return any(visit(item) for item in value.values())
            return False
        return visit(nodes)

    def invoke_method(self, owner, instance, name, params, body, args, line=0, return_type=None):
        call_node = _CURRENT_CALL_NODE.get()
        call_line = getattr(call_node, "line", 0) if call_node is not None else line
        node = Compile.QNode("method_call", line=call_line)
        if self.call_depth >= self.max_call_depth:
            self.error(node, "函数递归层数超过限制")
        values, types = self.bind_parameters(params, args, node, f"{owner.name}.{name}")
        # Constructors chain to the parent automatically when no explicit super.init(...) exists.
        if name == "init" and instance is not None and owner.parent is not None and not self._contains_super_init(body):
            parent_init = owner.parent.find_method("init")
            if parent_init is not None:
                parent_owner, parent_method = parent_init
                pp, pb, ps, pl, _override, parent_return = parent_method
                if ps:
                    self.error(node, "父类 init 不能是 static")
                if pp:
                    self.error(node, f"父类 {parent_owner.name}.init() 需要 {len(pp)} 个参数；请在子类构造函数中显式调用 super.init(...)")
                self.invoke_method(parent_owner, instance, "init", pp, pb, [], pl, parent_return)
        if instance is not None:
            values["self"] = instance
            types["self"] = QInstance
            values["__q_owner__"] = owner
            types["__q_owner__"] = QClass
        frame = Scope(values, types, set())
        self.call_depth += 1
        result = None
        try:
            self.execute(body, frame)
        except QReturn as ret:
            result = ret.value
        finally:
            self.call_depth -= 1
        effective_return_type = "void" if name == "init" and return_type is None else return_type
        return self.validate_return(result, effective_return_type, node, f"{owner.name}.{name}")

    def create_instance(self, qclass, args, node):
        instance = QInstance(qclass)
        # Initialize inherited fields from base to derived; each field gets its own slot.
        lineage = []
        current = qclass
        while current is not None:
            lineage.append(current)
            current = current.parent
        for owner in reversed(lineage):
            field_scope = Scope({"self": instance}, {"self": QInstance}, set())
            for typ_name, field_name, expr, field_node in owner.fields:
                expected = self.resolve_type(typ_name)
                if expected is None:
                    self.error(field_node, f"未知字段类型：{typ_name}")
                value = self.eval_expr(expr, field_scope)
                value = self.coerce_type(field_name, value, expected, field_node)
                object.__getattribute__(instance, "_q_fields")[field_name] = value
                object.__getattribute__(instance, "_q_field_types")[field_name] = expected
        init_found = qclass.find_method("init")
        if init_found:
            owner, init = init_found
            params, body, is_static, line, _override, return_type = init
            if is_static:
                self.error(node, "构造函数 init 不能声明为 static")
            if return_type not in (None, "void"):
                self.error(node, "构造函数 init 只能返回 void")
            self.invoke_method(owner, instance, "init", params, body, args, line, return_type)
        elif args:
            self.error(node, f"{qclass.name}() 不接受参数")
        return instance

    def _find_q_module(self, module_name: str):
        relative = Path(*module_name.split("." )).with_suffix(".qu")
        candidates = [self.base_dir / relative, self.base_dir / "Libs" / relative,
                      Path(__file__).resolve().parent / relative, Path(__file__).resolve().parent / "Libs" / relative,
                      Path.cwd() / relative, Path.cwd() / "Libs" / relative]
        candidates.extend(Path(entry) / relative for entry in sys.path if entry)
        for candidate in candidates:
            try:
                resolved = candidate.resolve()
            except OSError:
                continue
            if resolved.is_file():
                return resolved
        return None

    def load_q_module(self, module_name: str, node):
        path = self._find_q_module(module_name)
        if path is None:
            return None
        key = str(path)
        if key in self.module_cache:
            return self.module_cache[key]

        module_runtime = QRuntime(base_dir=path.parent, module_cache=self.module_cache)
        module_source = openfile(path)
        module_defaults = Compile.parse_module_defaults(module_source)
        module = QModule(module_name, module_runtime, path, module_defaults)
        # Cache before executing imports, so mutually-referencing modules do not recurse forever.
        self.module_cache[key] = module
        try:
            tree = Compile.parse_program(module_source)
            for item in tree:
                if item.kind == "wdimport":
                    if module_name in ("com", "memory") and _host_os.name != "nt":
                        _bind_wdimport_unavailable(item, module_runtime)
                    else:
                        _bind_wdimport(item, module_runtime, item)
                elif item.kind == "function":
                    name, params, is_static, override, return_type = item.value
                    if name in module_runtime.functions:
                        module_runtime.error(item, f"函数重复定义：{name}")
                    if override:
                        module_runtime.error(item, "顶层函数不能使用 override")
                    module_runtime.functions[name] = (params, item.children[0], is_static, override, return_type)
                elif item.kind == "class":
                    module_runtime.register_class(item)
            module_runtime.execute(
                [item for item in tree if item.kind not in ("function", "class", "wdimport")],
                Scope(module_runtime.globals, module_runtime.global_types, set()),
            )
            return module
        except Exception:
            self.module_cache.pop(key, None)
            raise

    def register_class(self, node):
        name, parent_name = node.value
        if name in self.classes or name in self.functions or name in self.globals or name in self.modules:
            self.error(node, f"名称重复定义：{name}")
        parent = None
        if parent_name:
            parent = self.classes.get(parent_name)
            if parent is None:
                self.error(node, f"父类 {parent_name!r} 尚未定义；父类必须先于子类声明")
        qclass = QClass(name, self, parent)
        self.classes[name] = qclass
        inherited_field_names = set()
        inherited_method_names = set()
        current = parent
        while current is not None:
            inherited_field_names.update(f[1] for f in current.fields)
            inherited_field_names.update(current.static_fields)
            inherited_method_names.update(current.methods)
            current = current.parent
        for member in node.children[0]:
            if member.kind in ("declare", "static_declare"):
                typ, field_name, expr = member.value
                if field_name in inherited_field_names or field_name in inherited_method_names:
                    self.error(member, f"不能覆盖继承的成员：{field_name}")
                if field_name in qclass.static_fields or any(f[1] == field_name for f in qclass.fields) or field_name in qclass.methods:
                    self.error(member, f"类成员重复定义：{field_name}")
                if member.kind == "static_declare":
                    if field_name.startswith("_"):
                        self.error(member, f"静态字段名不能以下划线开头：{field_name}")
                    if field_name in {"name", "runtime", "parent", "fields", "methods", "static_fields", "static_field_types"}:
                        self.error(member, f"静态字段名为保留名称：{field_name}")
                    expected = self.resolve_type(typ)
                    if expected is None:
                        self.error(member, f"未知静态字段类型：{typ}")
                    value = self.eval_expr(expr, Scope(self.globals, self.global_types, set()))
                    value = self.coerce_type(field_name, value, expected, member)
                    qclass.static_fields[field_name] = value
                    qclass.static_field_types[field_name] = expected
                else:
                    qclass.fields.append((typ, field_name, expr, member))
            elif member.kind == "function":
                method_name, params, is_static, override, return_type = member.value
                if method_name in {"name", "runtime", "parent", "fields", "methods", "static_fields", "static_field_types"}:
                    self.error(member, f"方法名为保留名称：{method_name}")
                if method_name in qclass.methods or any(existing[1] == method_name for existing in qclass.fields) or method_name in qclass.static_fields or method_name in inherited_field_names:
                    self.error(member, f"类成员重复定义或与继承字段冲突：{method_name}")
                if method_name == "init" and is_static:
                    self.error(member, "构造函数 init 不能声明为 static")
                if method_name == "init" and return_type not in (None, "void"):
                    self.error(member, "构造函数 init 只能返回 void")
                inherited = parent.find_method(method_name) if parent else None
                if method_name != "init":
                    if inherited and not override:
                        self.error(member, f"方法 {method_name} 已存在于父类；重写时必须写 override func")
                    if override and not inherited:
                        self.error(member, f"方法 {method_name} 没有可重写的父类方法")
                    if inherited:
                        _base_owner, base_method = inherited
                        base_params, _base_body, base_static, _base_line, _base_override, base_return_type = base_method
                        base_signature = [item[0] for item in base_params]
                        signature = [item[0] for item in params]
                        if signature != base_signature or is_static != base_static or return_type != base_return_type:
                            self.error(member, f"重写方法 {method_name} 的参数类型、返回类型和 static 属性必须与父类一致")
                elif override:
                    self.error(member, "构造函数 init 不需要 override")
                qclass.methods[method_name] = (params, member.children[0], is_static, member.line, override, return_type)
            else:
                self.error(member, f"类中暂不支持此成员：{member.kind}")
        return qclass

    def execute(self, nodes, scope=None):
        if scope is None:
            scope = Scope(self.globals, self.global_types, set())
        for node in nodes:
            kind, value = node.kind, node.value
            try:
                if kind == "function":
                    name, params, is_static, override, return_type = value
                    if override:
                        self.error(node, "顶层函数不能使用 override")
                    if name in self.functions or name in self.classes or name in self.globals or name in self.modules:
                        self.error(node, f"名称重复定义：{name}")
                    self.functions[name] = (params, node.children[0], is_static, override, return_type)
                elif kind == "import":
                    module_name = value
                    if (module_name in scope.values or module_name in self.globals
                            or module_name in self.classes or module_name in self.functions):
                        self.error(node, f"模块名 {module_name} 与变量名或类名冲突")
                    if module_name in self.modules:
                        continue
                    # POSIX development hosts retain their portable adapter.
                    # Windows loads the same executable .qu modules as native builds.
                    if module_name == "resource":
                        def resource_id(value):
                            return value.resource_id if isinstance(value, QResource) else int(value)
                        def resource_path(value):
                            rid = resource_id(value)
                            path = self.resource_ids.get(rid)
                            if path is None:
                                raise QRuntimeError(f"资源编号 {rid} 未声明")
                            return path
                        resource_buffers = []
                        owned_resource_buffers = {}
                        def resource_pointer(value):
                            import ctypes
                            payload = Path(resource_path(value)).read_bytes()
                            # Borrowed resource data stays alive for the module lifetime.
                            buffer = ctypes.create_string_buffer(payload, max(1, len(payload)))
                            resource_buffers.append(buffer)
                            return ctypes.addressof(buffer)
                        def resource_read(value):
                            import ctypes
                            payload = Path(resource_path(value)).read_bytes()
                            buffer = ctypes.create_string_buffer(payload, max(1, len(payload)))
                            address = ctypes.addressof(buffer)
                            owned_resource_buffers[address] = buffer
                            return address
                        def resource_release(address):
                            return owned_resource_buffers.pop(int(address), None) is not None
                        def resource_save(value, destination):
                            try:
                                Path(destination).write_bytes(Path(resource_path(value)).read_bytes())
                                return True
                            except OSError:
                                return False
                        def resource_delete_file(path):
                            try:
                                Path(path).unlink(missing_ok=True)
                                return True
                            except OSError:
                                return False
                        def resource_bytes(value):
                            return Path(resource_path(value)).read_bytes()
                        self.modules[module_name] = QStdModule("resource", {
                            "id": resource_id,
                            "find": resource_path,
                            "size": lambda value: Path(resource_path(value)).stat().st_size,
                            "data": resource_pointer,
                            "pointer": resource_pointer,
                            "read": resource_read,
                            "release": resource_release,
                            "save": resource_save,
                            "extract": resource_save,
                            "delete_file": resource_delete_file,
                            "bytes": resource_bytes,
                        })
                    elif module_name in ("strarray", "wdmem", "wdcom", "wdthread") or (module_name in STD_MODULES and _host_os.name != "nt"):
                        try:
                            if module_name == "sys":
                                self.modules[module_name] = STD_MODULES[module_name](self.program_argv, self.program_path)
                            elif module_name == "wdthread":
                                self.modules[module_name] = STD_MODULES[module_name](self)
                            else:
                                self.modules[module_name] = STD_MODULES[module_name]()
                        except Exception as exc:
                            self.error(node, f"标准库 {module_name!r} 初始化失败：{exc}")
                    elif module_name in self.SAFE_MODULES:
                        self.modules[module_name] = importlib.import_module(module_name)
                    else:
                        try:
                            q_module = self.load_q_module(module_name, node)
                        except Exception as exc:
                            self.error(node, f"加载 Q 模块 {module_name!r} 失败：{exc}")
                        if q_module is not None:
                            # Windows interpreter keeps the executable .qu module as
                            # the primary implementation, but fills collection/path
                            # APIs that the current native language ABI cannot yet
                            # express from the Python host adapter.
                            if _host_os.name == "nt" and module_name in ("os", "sys"):
                                host_module = (_stdlib_sys(self.program_argv, self.program_path) if module_name == "sys" else _stdlib_os())
                                object.__setattr__(q_module, "_q_host_values", host_module._q_values)
                            self.modules[module_name] = q_module
                        else:
                            self.error(node, f"找不到 Q 模块 {module_name!r}（预期文件 {module_name}.qu），且它不是允许导入的标准模块")
                elif kind == "global":
                    if scope.values is self.globals:
                        self.error(node, "global 只能在函数内部使用")
                    for name in value:
                        if name not in self.globals:
                            self.error(node, f"全局变量尚未定义：{name}")
                        scope.globals.add(name)
                elif kind == "class":
                    self.register_class(node)
                elif kind == "static_declare":
                    self.error(node, "static 字段只能声明在 class 内部")
                elif kind == "declare":
                    typ, name, expr = value
                    val = self.eval_expr(expr, scope)
                    expected = self.resolve_type(typ)
                    if typ == "list" and node.list_types is not None:
                        if not isinstance(val, list):
                            self.error(node, f"{name} 初始化值必须是 list")
                        try:
                            val = QTypedList(val, node.list_types)
                        except TypeError as exc:
                            self.error(node, str(exc))
                    if expected is None:
                        self.error(node, f"未知声明类型：{typ}")
                    val = self.check_type(name, val, expected, node)
                    if name in scope.globals:
                        self.error(node, f"不能在 global 声明后重新声明变量：{name}")
                    if name in scope.values:
                        # The same declaration statement may be reached on
                        # every loop iteration. Native code allocates one slot
                        # for that AST declaration and reruns its initializer;
                        # the interpreter must do the same instead of treating
                        # each iteration as a second source-level declaration.
                        if scope.declaration_nodes.get(name) is node:
                            scope.values[name] = val
                            scope.types[name] = expected
                            continue
                        self.error(node, f"变量 {name} 已经声明；如需修改其值，请直接赋值")
                    if name in self.modules:
                        self.error(node, f"变量名 {name} 与已导入模块名冲突")
                    if name in self.classes:
                        self.error(node, f"变量名 {name} 与类名冲突")
                    scope.values[name] = val
                    scope.types[name] = expected
                    scope.declaration_nodes[name] = node
                elif kind == "assign":
                    target, expr = value
                    val = self.eval_expr(expr, scope)
                    if target.kind == "name":
                        self.assign_name(target.value, val, scope, node)
                    elif target.kind == "attribute":
                        obj = self.eval_expr(target.children[0], scope)
                        try:
                            setattr(obj, target.value, val)
                        except Exception as exc:
                            self.error(node, f"成员赋值失败：{exc}")
                    elif target.kind == "index":
                        obj = self.eval_expr(target.children[0], scope)
                        index = self.eval_expr(target.children[1], scope)
                        if not isinstance(obj, list):
                            self.error(node, "索引赋值目前只支持 list")
                        if type(index) is not int:
                            self.error(node, "列表索引必须是 int")
                        try:
                            obj[index] = val
                        except IndexError:
                            self.error(node, f"列表索引越界：{index}")
                    else:
                        self.error(node, "赋值目标必须是变量名、对象成员或列表索引")
                elif kind == "if":
                    body, other = node.children
                    self.execute(body if self.eval_expr(value, scope) else other, scope)
                elif kind == "while":
                    body = node.children[0]
                    count = 0
                    while self.eval_expr(value, scope):
                        try:
                            self.execute(body, scope)
                        except QContinue:
                            pass
                        except QBreak:
                            break
                        count += 1
                        if count > 1_000_000:
                            self.error(node, "循环执行超过 1000000 次，已中止")
                elif kind == "for":
                    variable, iterable_expr = value
                    iterable = self.eval_expr(iterable_expr, scope)
                    if not isinstance(iterable, (list, tuple, str)):
                        self.error(node, "for in 循环要求 list、tuple 或 str")
                    count = 0
                    for item in iterable:
                        scope.values[variable] = item
                        scope.types[variable] = type(item)
                        try:
                            self.execute(node.children[0], scope)
                        except QContinue:
                            pass
                        except QBreak:
                            break
                        count += 1
                        if count > 1_000_000:
                            self.error(node, "循环执行超过 1000000 次，已中止")
                elif kind == "break":
                    raise QBreak()
                elif kind == "continue":
                    raise QContinue()
                elif kind == "return":
                    raise QReturn(self.eval_expr(value, scope) if value else None)
                elif kind == "exit":
                    code = self.eval_expr(value, scope) if value else 0
                    raise QExit(code)
                elif kind == "expr":
                    self.eval_expr(value, scope)
                else:
                    self.error(node, f"暂不支持的语句：{kind}")
            except QError:
                raise
            except QExit:
                raise
            except QReturn:
                raise
            except (QBreak, QContinue):
                raise
            except Exception as exc:
                self.error(node, f"执行 {kind} 语句失败：{exc}")

    def run(self, source, filename=None):
        if filename:
            source_path = Path(filename)
            if source_path.suffix and source_path.suffix.lower() != ".qu":
                raise QRuntimeError("只支持 .qu 源文件；.q 后缀已停止支持")
            source_path = source_path.resolve()
            self.base_dir = source_path.parent
            self.program_path = str(source_path)
        tree = Compile.parse_program(source)
        resource_nodes = [node for node in tree if node.kind == "resource"]
        if resource_nodes:
            rc_path = (source_path.with_suffix(".rc") if filename else self.base_dir / ("<memory>.rc"))
            if not rc_path.is_file():
                self.error(resource_nodes[0], f"找不到资源脚本：{rc_path}")
            try:
                rc_entries = Compile.parse_rc_file(rc_path)
            except Exception as exc:
                self.error(resource_nodes[0], f"读取资源脚本失败：{exc}")
            rc_map = {resource_id: str(file_path) for resource_id, file_path in rc_entries}
            declared_names = set()
            for resource_node in resource_nodes:
                resource_name, resource_id = resource_node.value
                if resource_name in declared_names:
                    self.error(resource_node, f"资源名称重复：{resource_name}")
                if resource_id not in rc_map:
                    self.error(resource_node, f"资源编号 {resource_id} 未在 {rc_path.name} 中定义")
                if resource_name in self.globals or resource_name in self.functions or resource_name in self.classes or resource_name in self.modules:
                    self.error(resource_node, f"资源名称与已有名称冲突：{resource_name}")
                declared_names.add(resource_name)
                self.globals[resource_name] = QResource(resource_id, rc_map[resource_id])
                self.global_types[resource_name] = QResource
                self.resource_ids[resource_id] = rc_map[resource_id]
        # Register all top-level functions before executing top-level statements.
        for node in tree:
            if node.kind == "function":
                name, params, is_static, override, return_type = node.value
                if override:
                    self.error(node, "顶层函数不能使用 override")
                if name in self.functions or name in self.classes or name in self.globals or name in self.modules:
                    self.error(node, f"名称重复定义：{name}")
                self.functions[name] = (params, node.children[0], is_static, override, return_type)
            elif node.kind == "class":
                self.register_class(node)
        try:
            self.execute([n for n in tree if n.kind not in ("function", "class", "resource")], Scope(self.globals, self.global_types, set()))
            if "main" in self.functions:
                result = self.call("main", [], Compile.QNode("call", ("main", [])))
                return int(result) if isinstance(result, int) and not isinstance(result, bool) else 0
            return 0
        except QExit as exc:
            return exc.code


def openfile(filename):
    if Path(filename).suffix.lower() != ".qu":
        raise QRuntimeError("只支持 .qu 源文件；.q 后缀已停止支持")
    with open(filename, "r", encoding="utf-8-sig") as f:
        return f.read()


def parse_cli_args(argv):
    """Parse the public qunorene command line.

    Supported forms:
      qunorene <source.qu> [program arguments...]
      qunorene -c <source.qu> [-link <resource.res>] [-out <output.exe>] [-w]

    Compile-only switches may appear in any order after the source file.
    """
    args = list(argv)
    if not args:
        return {"mode": "repl"}

    if args[0] == "-c":
        print('Qunorene Native Compiler')
        if len(args) < 2:
            raise QError("-c 后必须指定 .qu 源文件")
        source = args[1]
        if Path(source).suffix.lower() != ".qu":
            raise QError("只支持 .qu 源文件；.q 后缀已停止支持")

        windows_gui = False
        res_file = None
        output = None
        i = 2
        while i < len(args):
            option = args[i]
            if option == "-w":
                if windows_gui:
                    raise QError("-w 参数不能重复")
                windows_gui = True
                i += 1
            elif option == "-link":
                if res_file is not None:
                    raise QError("-link 参数只能指定一次")
                if i + 1 >= len(args) or args[i + 1].startswith("-"):
                    raise QError("-link 后必须指定 .res 文件")
                res_file = args[i + 1]
                if Path(res_file).suffix.lower() != ".res":
                    raise QError(f"资源链接文件必须是 .res：{res_file}")
                i += 2
            elif option == "-out":
                if output is not None:
                    raise QError("-out 参数只能指定一次")
                if i + 1 >= len(args) or args[i + 1].startswith("-"):
                    raise QError("-out 后必须指定输出文件名")
                output = args[i + 1]
                if not output.strip():
                    raise QError("-out 后必须指定输出文件名")
                i += 2
            else:
                raise QError(f"无法识别的编译参数：{option}")

        if output is None:
            output = str(Path(source).with_suffix(".exe"))
        return {
            "mode": "compile", "source": source,
            "windows_gui": windows_gui, "res_file": res_file,
            "output": output,
        }

    source = args[0]
    compile_only_options = ("-w", "-link", "-out")
    if source in compile_only_options:
        raise QError(f"参数 {source} 只能用于编译模式；编译请使用 qunorene -c xxx.qu")
    if Path(source).suffix.lower() != ".qu":
        raise QError("只支持 .qu 源文件；.q 后缀已停止支持")
    bad = next((option for option in compile_only_options if option in args[1:]), None)
    if bad is not None:
        raise QError(f"参数 {bad} 不能用于解释运行")
    return {"mode": "interpret", "source": source, "program_args": args[1:]}


def _validate_linked_resources(source, records, source_name, res_name):
    """Ensure every declared &resource ID exists as RT_RCDATA in the linked .res."""
    tree = Compile.parse_program(source)
    _program, symbols = Compile.lower_resource_declarations(tree)
    if not symbols:
        return
    available = {
        name for typ, name, _lang, _payload in records
        if typ == Compile.RT_RCDATA
    }
    missing = sorted(set(symbols.values()) - available)
    if missing:
        raise Compile.QCompileError(
            f"{source_name} 声明的资源编号 {missing} 不存在于链接文件 {res_name} 的 RCDATA 资源中"
        )


def _interactive(runtime):
    print(f"Qunorene {VERSION} 交互式解释器。输入 exit() 或 quit 退出。")
    while True:
        try:
            first = input(">>> ")
            if first.strip() in ("quit", "exit"):
                break
            lines = [first]
            if first.rstrip().endswith((":", "{")):
                while True:
                    continuation = input("... ")
                    if not continuation.strip():
                        break
                    lines.append(continuation)
                    if continuation.strip() == "}":
                        break
            runtime.run("\n".join(lines))
        except (EOFError, KeyboardInterrupt):
            print()
            break
        except Exception as exc:
            print(f"Q 错误：{exc}")


def run(argv=None):
    """Run the interpreter or compiler using the public qunorene CLI syntax."""
    runtime = QRuntime()
    raw_args = list(sys.argv[1:] if argv is None else argv)
    try:
        parsed = parse_cli_args(raw_args)
    except QError as exc:
        print(f"Q 命令行错误：{exc}")
        return 2

    mode = parsed["mode"]
    if mode == "repl":
        _interactive(runtime)
        return 0

    source = parsed["source"]
    if mode == "interpret":
        runtime.program_argv = parsed["program_args"]
        try:
            return runtime.run(openfile(source), filename=source)
        except Exception as exc:
            print(f"Q 运行错误：{exc}")
            return 1

    try:
        resource_blob = None
        res_file = parsed["res_file"]
        if res_file is not None:
            source_text = openfile(source)
            records = Compile.parse_res_file(res_file)
            _validate_linked_resources(source_text, records, source, res_file)
            resource_blob = Compile.build_resource_section(records)
        output = parsed["output"]
        Compile.compile_q_file(
            source, output,
            windows_gui=parsed["windows_gui"],
            resources=resource_blob,
        )
        return 0
    except Exception as exc:
        print(f"Q 编译错误：{exc}")
        return 1

if __name__ == "__main__":
    sys.exit(run())
