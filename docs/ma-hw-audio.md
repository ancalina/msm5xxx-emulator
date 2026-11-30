# Optional MA hardware audio

Set `ma_hw_backend` in `last_config.json` to your own MA-5 hardware DLL and the 32-bit helper; leave it `{}` to use the built-in renderer.

```json
{
  "ma_hw_backend": {
    "ma5": "C:/audio/M5_EmuHw.dll",
    "helper": "C:/audio/msm5xxx-ma-hw-helper.exe"
  }
}
```

On Linux/macOS use absolute local paths and add `"wine": "wine"` or an
absolute Wine executable path. The Wine installation must support Win32
programs. The backend settings API also accepts `ma_hw_backend` as an object.
Restart the emulator after changing it. DLL files are not included.

The host checks the file is a PE32 i386 DLL with all required `Hw_*` exports
without loading it. The helper repeats its checks before loading the DLL.
Export compatibility does not establish chip-generation compatibility:
this backend currently enables the verified MA-5 register interface only.
`ma2` and `ma3` paths can be recorded in the settings, but those generations
retain the built-in renderer until a compatible interface is implemented.

For a direct QEMU invocation, append these properties to the existing,
working MA-5 machine configuration:

```text
ma5-hw-dll=/absolute/M5_EmuHw.dll,ma-hw-helper=/absolute/msm5xxx-ma-hw-helper.exe,ma-hw-wine=wine
```

On Windows omit `ma-hw-wine`. QEMU doubles literal commas inside property
values; the Python launcher performs that escaping automatically. The helper
path and Wine command are single executable names, not shell command lines.
Keep the normal MA-5 audio model and PCM output enabled for fallback.

Only the audio samples come from the optional helper. The built-in chip
model still handles every guest read, interrupt, and virtual-time update.
The helper receives timestamped bus operations and advances against the
guest timeline. A helper launch error, timeout, malformed reply, overflow,
or unsupported interface disables the helper for that session; the existing
renderer continues. QEMU reports the reason to stderr. Restart the machine
to try the helper again after fixing the cause.

Build the helper with an i686 MinGW compiler:

```sh
i686-w64-mingw32-gcc -O2 -std=c11 -Wall -Wextra -municode \
  native/qemu/msm5xxx-ma-hw-helper.c -o msm5xxx-ma-hw-helper.exe
```

The helper deliberately terminates its own process on quit instead of
unloading the DLL. Use the matching helper and emulator protocol version.
