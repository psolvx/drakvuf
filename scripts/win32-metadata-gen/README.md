# win32-metadata-gen

Generates a HookDSL usermode-hook configuration from DRAKVUF Sandbox's
`hooks.txt` and Microsoft's Win32 metadata (`Windows.Win32.winmd`).

The generated hooks use export-name targets (`"export": "..."`) and typed
`auto` field descriptors, so they become active when matching DLLs are loaded
without requiring precomputed per-image RVAs.

## Requirements

- Rust/Cargo
- `windows-metadata = "0.60.0"` (crates.io dependency; see `Cargo.lock`)
- `Windows.Win32.winmd` from the
  `Microsoft.Windows.SDK.Win32Metadata` NuGet package

Example package extraction:

```console
mkdir -p /tmp/wmeta && cd /tmp/wmeta
curl -L -o win32metadata.nupkg \
  https://www.nuget.org/api/v2/package/Microsoft.Windows.SDK.Win32Metadata/71.0.52-preview
unzip -o win32metadata.nupkg
# winmd is under pkg/Windows.Win32.winmd
```

## Build

```console
cd scripts/win32-metadata-gen
cargo build --release
```

## Usage

```console
./target/release/win32-metadata-gen \
  --winmd /tmp/wmeta/pkg/Windows.Win32.winmd \
  --hooks /opt/drakvuf-sandbox/drakrun/data/hooks.txt \
  --out hooks.json
```

Arguments:

- `--winmd <file>` — path to `Windows.Win32.winmd`
- `--hooks <file>` — DRAKVUF Sandbox CSV hooks file
- `--out <file>` — output HookDSL config path
- `--help` — usage

Validate the generated config with:

```console
./build/src/libhookdsl/hookdsl_check hooks.json
# HOOKDSL_CONFIG_OK
```

## Input format

Each non-comment CSV line:

```text
DLL,function,action,type0,type1,...
```

- `action` is `log` or `log+stack`.
- The remaining columns are APIMON argument type labels used as a fallback for
  functions absent from both Win32 metadata and manual definitions.
- `log+stack` currently emits a warning and loses stack capture because HookDSL
  has no stack-capture directive yet.

## Resolution order

For each CSV hook:

1. **Win32 metadata** — match `ImplMap` module/import name, falling back to
   function name; derive parameter names, ordering, argument `auto` parsers,
   widths, `In`/`Out`/`Optional` flags, string encoding, struct layouts, and
   array length relationships.
2. **Built-in manual definitions** — `manual_hook_fields()` in `src/main.rs`
   covers functions absent from Win32 metadata, including:
   - `ntdll!LdrLoadDll`, `LdrGetDllHandle`, `LdrGetProcedureAddress`
   - `ntdll!RtlCreateUserProcess`, `RtlCreateUserThread`,
     `RtlDispatchException`, `RtlCompressBuffer`, `RtlDecompressBuffer`,
     `RtlSecureZeroMemory`, `DbgUiWaitStateChange`
   - `kernel32!CreateProcessInternalW`, `MoveFileWithProgressTransactedW`
   - `mswsock!ConnectEx`, `NSPStartup`
   - `setupapi!IsUserAdmin`, `msvcrt!system`, `pstorec!PStoreCreateInstance`
   - `jscript`, `mshtml`, and `wintrust` internal hooks
3. **Raw CSV fallback** — raw CSV types plus `Arg0`, `Arg1`, ... names.

The current `drakrun/data/hooks.txt` generates 302 hooks with 0 metadata
fallbacks.

## Emitted hooks

Each emitted hook has the shape:

```json
{
  "id": "kernel32_dll_DeleteFileW",
  "kind": "usermode",
  "image": "kernel32.dll",
  "export": "DeleteFileW",
  "phases": ["entry", "return"],
  "on_return": {
    "fields": [
      {"name": "lpFileName", "expr": "arg0", "auto": {"kind": "utf16"}},
      {"name": "ReturnValue", "expr": "ret", "auto": {"kind": "u64"}}
    ]
  },
  "emit": "api_called"
}
```

## Metadata notes

- `MemorySizeAttribute.BytesParamIndex` and
  `NativeArrayInfoAttribute.CountParamIndex` are used directly as 0-based
  `argN` indexes. This was verified against:
  - `kernel32!ReadFile`: `lpBuffer` (`arg1`) → `bytes_expr: "arg2"`
  - `ws2_32!WSASend`: `lpBuffers` (`arg1`) → `count_expr: "arg2"`
- `PVOID` buffers with size/count metadata become bounded `array` of `u8`
  using `bytes_expr`/`count_expr`.
- Arrays whose length derives from a parameter emit `max_bytes: 256`; runtime
  also hard-caps user-derived lengths to 256 bytes.
- `u8` byte arrays are formatted as lowercase hex strings by HookDSL.
- `UnicodeAttribute` and `W` suffixes select UTF-16 string parsing where
  applicable.
- Explicit-layout structs are emitted with their declared size and no field
  bodies where metadata does not expose field offsets.
- Generated hooks do not replace `apimon`'s legacy return/event formatting
  one-to-one; they emit structured HookDSL events with an `args` map.

## Output profile

The output has:

- `version: 2`
- `profile: "win32-metadata"`
- empty `layouts`, `modules`, `syscalls`
- `hooks` array in input order

Consumers that need a specific profile or additional WMI/syscall hooks should
merge the generated `hooks` array into their config.
