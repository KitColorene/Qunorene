# Qunorene standard library (0.24.13)

Files ending in `.qu` are source modules loaded by `import` and linked by the
native compiler. GUI, audio, Windows, OS-subset and process APIs are declared
in those source files using the same `wdimport` interface used by applications.
There are no `gui` or `audio` compiler lowering paths. `wdmem`, `wdcom`, and `wdthread` are compiler-provided native primitives with interpreter adapters.

## Executable source modules

- `math.qu`: portable arithmetic helpers.
- `windows.qu`: low-level Windows process/tick-count wrappers.
- `gui.qu`: Win32 top-level windows, child controls, custom four-argument window procedures, message pump, text access, positioning, menus and message-box wrappers.
- `audio.qu`: unified Media Foundation Source Reader decoding and WASAPI shared-mode playback for MP3, common PCM WAV, WMA and AAC/M4A; asynchronous worker, pause/resume, stop, looping and per-stream volume controls; beep and optional external FLAC shell-open helpers remain.
- `ini.qu`: UTF-8 INI profile access using the Windows profile APIs (`get`,
  `get_int`, `set`, `delete_key`, and `delete_section`).
- `file.qu`: file-handle I/O through `CreateFileW`, `ReadFile`, `WriteFile`, `SetFilePointerEx` and related Win32 APIs. Supports UTF-8 text, raw byte buffers, append/update modes, seeking, size/EOF checks, flushing, truncation and explicit close/free.
- `os.qu`: Windows file existence/type checks, directory creation/removal,
  directory enumeration (`listdir`), rename, current-directory changes,
  environment get/set, current-directory and absolute-path queries, basename
  and dirname extraction, path joining/absolute checks, executable path and
  executable directory queries, and shell command execution.
  String-returning APIs use generic `wstr`/`wstr_alloc` FFI return types. CRT
allocated wide results are released after conversion; the UTF-8 Q string stays
allocated until process exit because managed string ownership is not available.
- `sys.qu`: process ID, 32/64-bit tick count, command-line text, native
  `argv()` parsing, platform/build metadata, process creation, waiting, exit-code
  retrieval, termination, and handle cleanup. `start_capture()` redirects child
  stdout/stderr to files for reading after `wait()` completes.
- `memory.qu`: explicit `VirtualAlloc`/`VirtualFree` buffers and direct 32/64-bit or pointer-sized field accessors. These scalar accesses are not atomic.
- `com.qu`: generic COM vtable helpers for `IUnknown` and low-arity methods; `wdcom` compiler intrinsics support 0–8 explicit method arguments.

- `audio_exp.qu`: compatibility shim forwarding to the unified `audio.qu` backend.
- `array.qu`: resizable unmanaged signed-int64 arrays (`new`, `append`, `get`,
  `set`, `length`, `capacity`, `valid_index`, `free`).
- `strarray.qu`: resizable arrays of UTF-8 string pointers (`new`, `append`,
  `append_ptr`, `get`, `set`, `length`, `capacity`, `valid_index`, `free`,
  `free_owned`). This is an explicit handle API, not a language-level generic
  list or garbage-collected container.
- `resource.qu`: numeric `RCDATA` lookup, byte size, borrowed data pointer,
  caller-owned full-data copies (`read`/`release`), complete resource extraction
  (`save`/`extract`), and deletion of extracted files (`delete_file`).

GUI/audio default arguments are declared with generic `# @defaults` metadata
in the module source. The interpreter and native linker apply the same values.


## GUI (`gui.qu`)

`gui` is a Windows-only Win32 windowing layer. The native compiler and the
interpreter share the same declarations, but window creation, message dispatch,
and native callbacks require a compiled Windows executable.

```qu
import gui
import wdthread

func window_proc(int hwnd, int message, int wparam, int lparam) -> int {
    if message == 0x111 { # WM_COMMAND
        if wparam == 1001 {
            gui.message_box("Button clicked", "Qunorene", 0x40)
            return 0
        }
    }
    return gui.default_proc(hwnd, message, wparam, lparam)
}

func main() {
    gui.set_handler(wdthread.address("window_proc"))
    int window = gui.create_window("Qunorene", 640, 480)
    if window == 0 { return 1 }
    gui.create_button(window, "Click", 1001)
    gui.show(window, 5)
    return gui.message_loop()
}
```

Core APIs: `create_window`, `create_control`, `create_button`, `create_label`,
`create_edit`, `show`, `close`, `is_window`, `set_text`, `get_text`,
`set_position`, `resize`, `enable`, `focus`, `set_handler`, `default_proc`,
`post_message`, `send_message`, `message_loop`, `quit`, `create_menu`,
`create_popup_menu`, `append_menu`, `set_menu`, `destroy_menu`, and
`message_box`. Handles and callback addresses are represented as `int`.

A window callback has four `int` parameters matching `WNDPROC`:
`(hwnd, message, wparam, lparam) -> int`. Call `gui.default_proc()` for
messages not consumed by the application. `gui.message_loop()` returns the
`WM_QUIT` exit code or `-1` on failure. `create_button`, `create_label`, and
`create_edit` create controls at initial default positions; use `set_position`
and `resize` to lay them out. The current GUI module is an initial Win32
foundation; richer notifications, accelerators, dialogs, RichEdit integration,
and advanced control helpers will be added in later stages. `get_text()` returns
a process-lifetime Q string, so repeated calls retain their converted UTF-8 buffers.

## OS paths, processes, and INI files

`os.qu` includes `join(directory, name)`, `isabs(path)`, `executable_path()`,
and `executable_dir()` in addition to its filesystem helpers. `executable_dir()`
returns the directory containing the running native EXE, which is useful for
locating an adjacent `config.ini`.

`sys.qu` provides `start(command_line, working_directory)`,
`start_capture(command_line, working_directory, stdout_path, stderr_path)`,
`wait(process, timeout_ms)`, `child_process_id(process)`, `exit_code(process)`, `terminate(process, code)`,
and `close_process(process)`. A process handle returned by `start*()` must be
released with `close_process()`. `wait()` returns true only when the child exits;
`exit_code()` returns 259 while it is still active. `start_capture()` writes
stdout and stderr to separate files; read those files after the process exits.
The working-directory argument must be a valid, non-empty path. Command lines
should quote executable and file paths containing spaces.

`ini.qu` provides `get(filename, section, key, default_value)`, `get_int()`,
`set()`, `delete_key()`, and `delete_section()`. It uses the native Windows INI
profile APIs and stores values as UTF-8 Q strings.

## File I/O (`file.qu`)

`file` is the standard file-handle module. It uses Win32 file handles in the
native compiler and the same public API through a portable interpreter adapter
on non-Windows development hosts. Text data is UTF-8. Handles are explicit: a
file handle must be closed with `file.close()`, and every byte-buffer handle
returned by `file.read_bytes()` must be released with `file.buffer_free()`.

```qu
import file

func main() {
    int f = file.open("hello.txt", "w")
    if f == 0 { return 1 }
    file.write(f, "Hello Qunorene!\n")
    file.flush(f)
    file.close(f)

    f = file.open("hello.txt", "r")
    if f == 0 { return 2 }
    str content = file.read(f)
    print(content)
    file.close(f)
    return 0
}
```

Supported open modes: `r`, `w`, `a`, `r+`, `w+`, `a+`, and their `b`
spellings (`rb`, `wb`, `ab`, `r+b`, `w+b`, `a+b`). The `b` marker selects
byte-oriented intent; all file contents are bytes internally. `read()` decodes
UTF-8; `write()` encodes UTF-8. For arbitrary binary content use
`read_bytes()`, `buffer_data()`, `buffer_size()`, `write_buffer()` or
`write_bytes()`. A byte buffer is an opaque handle, not a Q string.

Public API:

- `file.open(path, mode="r") -> int`: returns a nonzero opaque file handle, or
  `0` on failure.
- `file.close(handle) -> bool`, `file.flush(handle) -> bool`.
- `file.read(handle, count=-1) -> str`: read UTF-8 text; `-1` means to EOF.
- `file.write(handle, text) -> int`: write UTF-8 bytes and return bytes written,
  or `-1` on failure.
- `file.read_bytes(handle, count=-1) -> int`: read bytes into an owned buffer
  handle; `0` means failure.
- `file.buffer_data(buffer) -> int`: native pointer to the buffer data; valid
  until `buffer_free()`.
- `file.buffer_size(buffer) -> int`, `file.buffer_text(buffer) -> str`,
  `file.buffer_free(buffer) -> bool`.
- `file.write_buffer(handle, buffer) -> int` or
  `file.write_bytes(handle, pointer, count) -> int`.
- `file.seek(handle, offset, origin) -> int`: origin `0`=beginning, `1`=current,
  `2`=end; returns the new position or `-1`.
- `file.tell(handle) -> int`, `file.size(handle) -> int`, `file.eof(handle) -> bool`.
- `file.truncate(handle) -> bool`: truncate at the current position.
- `file.last_error() -> int`: most recent Win32 error code.

File and byte-buffer handles are manually managed. Always close/free them,
including on error paths. The current text API assumes UTF-8 and returns an
empty string for invalid UTF-8 or an empty read; use `read_bytes()` when the
distinction matters. A single `read_bytes()` request is limited to 1 GiB to
keep allocations bounded. Text writes use NUL-terminated Q strings, so arbitrary
binary data must use the byte-buffer APIs. The native Win32 implementation has
been compile/PE validated; runtime behavior still requires Windows 10 22H2 testing.

## FFI

`wdimport "name.dll" { ... }` is the only native DLL binding mechanism. Return type `hresult` represents a signed 32-bit Windows HRESULT and is sign-extended from EAX.
The interpreter loads these declarations with the Windows x64 ABI on Windows;
the native compiler emits late-bound DLL calls using the same declarations.
`wdthread.address("callback")` is a native-only compiler intrinsic that returns a
Q function address for callbacks with signature `func callback(int) -> int` or
`func callback(int, int, int, int) -> int`; both use the Windows x64 ABI. The
interpreter provides an explicit stub and does not execute callback pointers.
`wdmem.wide_string("literal")` returns a pointer to an immutable UTF-16LE
string literal stored in the executable image. It is intended for Win32
structures that require persistent wide-string pointers.
On non-Windows hosts, importing most modules that require Windows DLLs fails
explicitly. The `com` and `memory` modules can be imported for portable
inspection, but calls into their Windows-only APIs fail when invoked. The portable POSIX interpreter adapter retains the broader legacy
`os`/`sys` host API for development and tests.


## Current limits (0.24.12)

`os.listdir(path)` and native `sys.argv()` return an integer string-array
handle. Use `strarray.length(handle)` and `strarray.get(handle, index)` to read
items. Call `strarray.free_owned(handle)` for arrays whose strings were each
allocated by the standard library; use `free()` for arrays borrowing existing
Q strings. `sys.argv[0]` is the absolute `.qu` source path in interpreter mode
and the full executable path in native mode; user arguments begin at index 1.
Q source currently reads these handle-backed values with
`strarray.get(argv_handle, index)`; bracket-index syntax is not implemented yet.
Native directory enumeration and argv parsing are PE-link tested but still
need execution on Windows 10 22H2. `os.walk` and `os.join` remain pending. Native `getsize` is limited to the low 32-bit
size. The arrays are unmanaged and are not language-level `list[T]` values. `wdcom.callN`/`call_hresultN` perform zero-based COM vtable dispatch (N=0..8). `com` now wraps COM apartment initialization, GUID parsing, and `CoCreateInstance`; the caller owns apartment pairing, interface validity, slot correctness, and reference lifetime. HRESULT calls sign-extend EAX. The COM implementation has PE/disassembly and fake-vtable interpreter tests, but no real Windows COM runtime test yet.

## Embedded resources

Application source can declare resources with `&resource NAME ID`. The
interpreter resolves IDs through the same-basename `.rc` file; native builds
compile and link the `.rc` resource data into the PE image. The built-in RC
fallback handles numeric `RCDATA` entries.

`resource.data(id)` returns a borrowed pointer into the resource image;
`resource.size(id)` returns the complete byte count. The OS owns the mapped
resource data, so that pointer must not be passed to `memory.free()` or
`resource.release()`. `resource.read(id)` instead allocates a private writable
copy containing the entire resource; release it with `resource.release(ptr)`.
`resource.save(id, path)` / `resource.extract(id, path)` write the complete
resource to a file, and `resource.delete_file(path)` removes an extracted file.
The interpreter exposes the same API; `resource.bytes(id)` remains a
convenience byte-copy helper there.

Use the same public call for both ordinary files and embedded audio:
`audio.play(path)` or `audio.play(MP3_2)`. When interpreting, `MP3_2` resolves
to the filename recorded for that ID in the same-basename `.rc` file, preserving
the interpreter's file-based behavior. When compiling, the compiler recognizes
that the argument is a resource symbol, links the `.rc` data into the PE image,
and internally selects the memory-stream playback backend. Users do not need
to call `audio.play_resource` directly. It does not extract a file.
`resource.data(id)` supplies the mapped PE resource bytes to `SHCreateMemStream`,
which creates an in-memory `IStream`;
`MFCreateMFByteStreamOnStream` wraps it as an `IMFByteStream`, and
`MFCreateSourceReaderFromByteStream` feeds the existing Media Foundation decode
and WASAPI output path. The Windows stream objects are retained for the complete
playback lifetime and released after the Source Reader. This works for both
synchronous and asynchronous playback, including loop recreation; no temporary
file is created.

Example (with a matching `mp3.rc` containing `101 RCDATA "n.mp3"`):

```qu
import audio
import resource
&resource MP3_2 101

func main() {
    int length = resource.size(MP3_2)
    int buffer = resource.read(MP3_2)
    print(length)
    if buffer != 0 {
        # Process the complete resource bytes through pointer APIs here.
        resource.release(buffer)
    }
    audio.play(MP3_2)
    return 0
}
```


## Unified audio tests (0.24.12)

Build the synchronous smoke test with `python Compile.py examples/audio_test.qu AudioTest.exe` and run `AudioTest.exe "C:\Media\sample.mp3"`.

Build the control test with `python Compile.py examples/audio_control_test.qu AudioControlTest.exe`, then run `AudioControlTest.exe "C:\Media\long-test.mp3" loop`. Use a file longer than six seconds. It exercises async playback, pause, volume change, resume and stop; the optional third argument enables looping. `audio.play_state()` returns 0=idle, 1=playing, 2=paused, 3=completed, 4=stopped, or a negative failure code. `audio.set_volume(percent)` accepts 0..100. `audio.stop()` waits for the worker to finish cleanup and clears the current state. Synchronous infinite looping is intentionally rejected. Seek and device-change recovery are not implemented. The new controls require Windows runtime verification; successful PE compilation is not evidence of audible behavior.


## Command line (qunorene.exe)

- `qunorene <source.qu>`: interpret a Q source file. Additional arguments are
  passed to the program and appear after `sys.argv[0]`.
- `qunorene -c <source.qu>`: compile to a same-name `.exe`. If the source
  declares `&resource`, the compiler automatically requires and reads the
  same-directory, same-basename `.rc` file.
- `qunorene -c <source.qu> -link <resource.res>`: compile and link the
  specified Windows `.res` file. When `-link` is present, the compiler does
  not search for a same-name `.rc` file. Every declared `&resource` ID must
  exist as an `RCDATA` entry in the specified file.
- `qunorene -c <source.qu> -out <output.exe>`: choose the output executable
  name. If omitted, the output uses the source file's basename with `.exe`.
- `qunorene -c <source.qu> -w`: compile as a Windows GUI executable without
  a console. `-w` may be combined with `-link` and `-out`, but is invalid in
  interpreter mode.

Compiler options may appear in any order after the source file. `-link`,
`-out`, and `-w` may each be specified at most once. `-link` requires a `.res`
file. Without `-link`, a source declaring `&resource` automatically requires
its same-directory, same-basename `.rc` file.
