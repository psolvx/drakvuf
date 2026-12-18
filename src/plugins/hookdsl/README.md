# hookdsl plugin

Standalone DRAKVUF plugin for exercising HookDSL hooks. The production
`syscalls` and `apimon` plugins also consume the same `--hookdsl-config`
format; this plugin is useful for testing configs and HookDSL output in
isolation.

## Enable and run

Build with the `plugin-hookdsl` option:

```console
meson configure build -Dplugin-hookdsl=true
ninja -C build
```

Run:

```console
sudo ./build/drakvuf \
  -d vm-1 \
  -r /var/lib/drakrun/profiles/kernel.json \
  -a hookdsl \
  --hookdsl-config src/plugins/hookdsl/wmi_hooks.json \
  -o json
```

`--hookdsl-config` is required when the plugin is enabled; the plugin fails
startup if it is missing or invalid.

## Behavior

- Loads and compiles the HookDSL config with `libhookdsl`.
- Installs syscall entry/return hooks for configured syscall hooks.
- Installs DLL-load usermode hooks by profile symbol/RVA or export name.
- Installs selective retroactive hooks for usermode hooks with
  `retroactive.enabled` using process image/module/commandline/pid filters.
- Emits configured HookDSL events and `hookdsl_error` records as JSON via the
  shared adapter in `hookdsl_adapter.*`.

See `src/libhookdsl/README.md` for the DSL/config reference and
`wmi_hooks.json` for a working example targeting WMI correlation hooks.
