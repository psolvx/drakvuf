# libhookdsl

`libhookdsl` is the host-independent HookDSL engine used by the `syscalls`,
`apimon`, and standalone `hookdsl` plugins.

It compiles a JSON configuration into immutable hook programs and evaluates
those programs at hook entry/return time. It does not access guest memory
directly: plugins provide a `MemoryReader` and optional field resolvers through
`HookContext`.

## Layout

- `hookdsl.hpp` — public types and `HookRuntime` API.
- `expr.cpp` — expression lexer/parser, bytecode compiler, and stack interpreter.
- `auto.cpp` — bounded metadata-driven value parser (`auto` fields).
- `config_loader.cpp` — JSON config compiler and validation.
- `runtime.cpp` — hook matching, entry/return capture, field evaluation, events/errors.
- `check.cpp` — standalone unit and config validation tests.

Build and run tests from the DRAKVUF build directory:

```console
ninja -C build
meson test -C build hookdsl_check --print-errorlogs
```

Validate a config file directly:

```console
./build/src/libhookdsl/hookdsl_check path/to/config.json
# HOOKDSL_CONFIG_OK
```

## Config format

Top-level object:

```json
{
  "version": 2,
  "profile": "win10-19041-x64",
  "layouts": {
    "port_pid": 8,
    "port_tid": 16
  },
  "modules": {
    "wbemcore.dll": {
      "symbols": {
        "CCoreQueue::Enqueue": 109600
      }
    }
  },
  "syscalls": {
    "NtAlpcSendWaitReceivePort": {
      "argc": 8,
      "args": [
        {"name": "PortHandle", "type": "handle"},
        {"name": "Flags", "type": "u32"},
        {"name": "SendMessage", "type": "ptr"},
        {"name": "SendMessageAttributes", "type": "ptr"},
        {"name": "ReceiveMessage", "type": "ptr"},
        {"name": "BufferLength", "type": "u32"}
      ]
    }
  },
  "hooks": []
}
```

- `version` must be `2`.
- `profile` is matched by per-hook `profile` if present.
- `layouts` supplies `layout.<name>` constants to expressions.
- `modules` supplies RVA lookup for usermode `symbol` targets.
- `syscalls` supplies `argc` and named/typed argument metadata for syscall
  hooks. `args` entries may include `type` and `width` (1, 2, 4, or 8 bytes);
  width masks raw values loaded from arguments.
- `hooks` is an array of unique hook IDs.

## Hook targets

### Usermode hooks

```json
{
  "id": "wmi_enqueue",
  "kind": "usermode",
  "image": "wbemcore.dll",
  "symbol": "CCoreQueue::Enqueue",
  "process": {"image": "svchost.exe"},
  "phases": ["entry", "return"],
  "save": {
    "request": "arg0"
  },
  "on_return": {
    "fields": [
      {"name": "request", "type": "ptr", "expr": "request"}
    ]
  },
  "emit": "wmi_enqueue"
}
```

A usermode hook needs exactly one target form:

- `"export": "DeleteFileW"` — resolve by export name at DLL load time. Export
  hooks cannot be combined with `symbol`/`rva` or `retroactive`.
- `"symbol": "..."` — RVA looked up in `modules[image].symbols`.
- `"rva": 12345` — explicit RVA.

Optional `"process": {"image": "name.exe"}` filters callbacks by process image
(case-insensitive).

### Syscall hooks

```json
{
  "id": "alpc_recv",
  "kind": "syscall",
  "syscall": "NtAlpcSendWaitReceivePort",
  "phases": ["entry", "return"],
  "save": {
    "receive_buffer": "arg4"
  },
  "on_return": {
    "when": "ret == 0 and receive_buffer != 0",
    "fields": [
      {"name": "peer_pid", "type": "pid",
       "expr": "deref_u64(receive_buffer + layout.port_pid)"},
      {"name": "peer_tid", "type": "tid",
       "expr": "deref_u64(receive_buffer + layout.port_tid)"}
    ]
  },
  "emit": "alpc_recv"
}
```

`"auto_args": true` opts a syscall hook into automatic argument parsing using
the host's syscall argument table/parser bridge (`HookContext::auto_syscall_args`).
It is only valid on syscall hooks and defaults to `["entry", "return"]` phases.
Explicit fields can still be added and overwrite automatic fields by name.

### Retroactive hooks

`retroactive` selects already-running processes at plugin startup. Its filter is
used only for installation; normal hook/process filters remain separate.

```json
{
  "id": "wmi_worker",
  "kind": "usermode",
  "image": "wbemcore.dll",
  "symbol": "CAsyncReq_ExecMethodAsync::Execute",
  "retroactive": {
    "enabled": true,
    "filter": {
      "image": "svchost.exe",
      "has_modules": ["wbemcore.dll"],
      "commandline_contains": ["-s Winmgmt"],
      "pid": 123,
      "ppid": 4,
      "bitness": 64
    }
  },
  "phases": ["entry", "return"],
  "on_return": {
    "fields": [
      {"name": "request", "type": "ptr", "expr": "arg0"}
    ]
  },
  "emit": "wmi_worker"
}
```

Rules:

- Retroactive hooks must be usermode hooks with `symbol` or `rva`.
- Export targets cannot be retroactive.
- Empty filters are rejected.
- Shared hosts (`svchost.exe`, `dllhost.exe`, `rundll32.exe`) require
  `has_modules`, `commandline_contains`, or `pid`; an image-only filter is
  rejected.
- Filter strings are matched case-insensitively.

## Phases and lifecycle

- `phases` controls emitted phases: `"entry"`, `"return"`, or both.
- Without `phases`: a hook with `on_return` or `auto_args` defaults to both
  phases; otherwise entry only.
- `on_return` requires the entry and return phases.
- Top-level `fields` are entry fields and are rejected when a return phase is
  present (unless the hook is `auto_args`).
- A non-`auto_args` hook with a return phase requires `on_return`.
- `save` expressions run at entry before `when`, so saved names can be used in
  entry `when` and fields.
- `ret` is available in return `when`/fields only; it is rejected at compile
  time in entry expressions.
- `parent` is available only inside nested map field expressions.
- Any field/when failure normally suppresses the event and produces a
  `RuntimeError`; `"optional": true` omits that field/condition instead.

## Expressions

Available values:

- `argN` — positional 0-based argument.
- `arg.<name>` — named syscall argument from `syscalls[syscall].args`.
- `layout.<name>` — constant from top-level `layouts`.
- Saved name — value from `save` (entry `when`/fields and return expressions).
- `ret` — return value (return phase only).
- `parent` — enclosing map field expression value (nested map fields only).
- `pid`, `tid`, `teb` — context values.

Operators/functions:

```text
+ - * & | == != < <= > >= and or not ! ()
deref_u8(x) deref_u16(x) deref_u32(x) deref_u64(x) deref_ptr(x)
u8(x) u16(x) u32(x) u64(x) s32(x) s64(x)
nt_success(x)
```

Notes:

- Comparisons `< <= > >=` are signed 64-bit comparisons. Use `nt_success` for
  `NTSTATUS`; avoid signed comparisons for high-bit-set pointer/range checks.
- Bit shifts are not supported.
- Arguments with metadata widths are masked when loaded.
- Dereference failures propagate as structured `ReadStatus` values rather than
  becoming zero.

## Fields

Each field has a name and either an expression, a resolver, an `auto`
descriptor, or nested map fields.

```json
{
  "name": "FileHandle",
  "type": "string",
  "expr": "arg0",
  "resolve": "filename_from_handle",
  "optional": true,
  "when": "arg0 != 0",
  "replaces": "FileHandle"
}
```

Supported `type` values:

- Numeric/handle types: `u8`, `u16`, `u32`, `u64`, `ptr`, `pid`, `tid`, `handle`, `bool`.
- `string` — requires a string resolver.
- `map` — requires nested `fields`; nested fields can use `parent`.

`ptr`, `handle`, and auto pointer/handle values are formatted as `0x...` hex.
PIDs/TIDs/sizes/flags remain decimal.

`optional: true` omits the field when evaluation/resolution/read fails.
`replaces` records the value in `Event::arg_replacements`; plugins may expose
it as replaced original arguments.

### Resolvers

Host adapters provide `HookContext::field_resolver`. Supported names:

| Resolver | Output type | Meaning |
|---|---|---|
| `pid_from_handle` | numeric | Resolve process handle to PID |
| `tid_from_handle` | numeric | Resolve thread handle to TID |
| `pid_from_thread_handle` | numeric | Resolve thread handle to owning PID |
| `ascii_string` | string | Read NUL-terminated ANSI string at expression value |
| `unicode_string` | string | Read `PUNICODE_STRING`-style Unicode string |
| `filename_from_handle` | string | Resolve file handle to filename |
| `filename_from_object_attributes` | string | Resolve `OBJECT_ATTRIBUTES` filename |

Resolver failure is an event error unless the field is `optional`.

## Automatic `auto` parsing

`auto` compiles a bounded typed descriptor. Expression evaluation produces a
raw value/address; the parser then reads guest memory according to the
descriptor. This is used for metadata-generated API hooks and syscall parsers.

```json
{
  "name": "lpOutBuffer",
  "expr": "arg4",
  "optional": true,
  "auto": {
    "kind": "array",
    "elem": {"kind": "u8"},
    "bytes_expr": "deref_u32(arg6)",
    "max_bytes": 256,
    "max_elements": 256
  }
}
```

Auto kinds:

```text
u8 u16 u32 u64 i8 i16 i32 i64 bool ptr handle
guid ascii utf16 struct array
```

Options:

- `deref: true` — for scalar/pointer/handle kinds, read `sizeof(kind)` bytes at
  the expression value instead of returning the value directly.
- `ascii` / `utf16` — read NUL-terminated string at expression value;
  `max_string` bounds bytes.
- `guid` — format a 16-byte GUID at expression value.
- `struct` — requires `fields`; each field has `name`, `offset`, optional
  `optional`, and exactly one of:
  - `auto`: inline parser at `address + offset`
  - `ptr_to`: read pointer-sized value at `address + offset`, then parse target
    at that pointer.
- `array` — requires `elem` and exactly one of `count`, `count_expr`, or
  `bytes_expr`.
  - Arrays of `u8` are emitted as lowercase `0x...` hex strings.
  - Other arrays are emitted as maps keyed by index.
  - Arrays whose length comes from `count_expr` or `bytes_expr` are hard-capped
    to 256 bytes regardless of `max_bytes`, limiting guest-controlled output.

Bounds:

- `max_depth` default 2 (maximum 8)
- `max_elements` default 64 (maximum 65536)
- `max_bytes` default 16384 (maximum 1 MiB)
- `max_string` default 4096 (maximum 1 MiB)

Memory reads return explicit `ReadStatus` values (`Unmapped`, `InvalidAddress`,
`ShortRead`, `IoError`); failed reads are never silently converted to zero.

## Host integration

Core flow:

```cpp
hookdsl::HookProgram program = hookdsl::compile_config(path);
hookdsl::HookRuntime runtime(program);
```

At hook entry:

1. Check `runtime.has_syscall(name)` or `usermode_requirements*(...)` to avoid
   work for unrelated hooks/processes.
2. Build `HookContext` with `pid`, `tid`, `process_image`, `args`, `teb`,
   `address_space`, `memory`, and `field_resolver`.
3. Call `invoke_syscall`, `invoke_usermode`, `invoke_usermode_symbol`, or
   `invoke_usermode_export`.
4. Store returned `PendingInvocation` objects with the return trap.

At return:

1. Fill `HookContext::ret` and call `complete_return(pending, ctx)`.
2. Drain `runtime.take_events()` / `runtime.take_errors()`.

Event output is host-defined; events carry `event`, `hook`, `pid`, `tid`,
`process`, `phase`, `fields`, and `arg_replacements`.

## Current limits

- Stack capture is not represented in the DSL yet.
- Linux-specific syscall flag parsers are not provided by `libhookdsl` itself;
  syscall automatic parsing is supplied by the host callback (currently the
  Windows `syscalls` parser bridge).
- Expression arithmetic/comparisons operate on 64-bit integers; there is no
  floating point or shift operator.
- Auto struct layout offsets come from the generated descriptor; callers
  generating descriptors for arbitrary builds must validate module identity/RVA
  against the loaded image before installing hooks.
