# Optional MA hardware audio

Set `ma_hw_backend` in `last_config.json` to your own MA-5 hardware DLL and the 32-bit helper; leave it `{}` to use the built-in renderer. MA-2 and MA-3 models can also feed this interface through the optional translator.

```json
{
  "ma_hw_backend": {
    "ma2": "C:/audio/M5_EmuHw.dll",
    "ma3": "C:/audio/M5_EmuHw.dll",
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
Only the path matching the active chip is selected; you may configure just that
entry. All three entries expect an MA-5 register-interface DLL. The helper always
receives generation 5. MA-2/MA-3 register bytes are decoded by their existing
models, then translated into MA-5 immediate commands. Raw legacy bus traffic is
never mixed with those commands. Export validation checks the required interface,
not a guarantee of identical timbre across generations.

For a direct QEMU invocation, append these properties to the existing,
working machine configuration (replace `ma2` with its active chip):

```text
ma2-hw-dll=/absolute/M5_EmuHw.dll,ma-hw-helper=/absolute/msm5xxx-ma-hw-helper.exe,ma-hw-wine=wine
```

On Windows omit `ma-hw-wine`. QEMU doubles literal commas inside property
values; the Python launcher performs that escaping automatically. The helper
path and Wine command are single executable names, not shell command lines.
Keep the normal audio model and PCM output enabled for fallback.

Only the audio samples come from the optional helper. The built-in chip
model still handles every guest read, interrupt, and virtual-time update.
The helper receives timestamped bus operations and advances against the
guest timeline. A helper launch error, timeout, malformed reply, overflow,
or unsupported interface disables the helper for that session; the existing
renderer continues. QEMU reports the reason to stderr. Restart the machine
to try the helper again after fixing the cause.

## Legacy translation and limits

MA-2 translation handles decoded FM voices, scheduled notes and gate releases,
direct pitch/key registers, channel level/pan/pitch bend, and bounded ADPCM
streaming. FM operator records are repacked into the MA-5 format. Nonzero
modulation depths without a verified mapping are counted and omitted. Missing
voices use a marked fallback. ADPCM buffers hold at most 4,096 bytes per gate or
direct start; longer streams are counted as truncated. ADPCM level mapping and
FIFO-starvation padding remain approximations.

MA-3 translation maps its FM/WT slots and channel registers, uploads referenced
RAM voice/sample spans, and handles source resets and live WT sample uploads.
ROM voice/sample pointers are passed to the target ROM with an approximation
counter because corresponding addresses do not prove identical instruments.
The source sequencer/timer controls remain local: decoded operation timestamps
drive the target instead. Unmapped power, bank, and effect controls are counted.

The translator emits bounded immediate packets with at most 64 data bytes; it
does not use the target delayed FIFO. The helper horizon waits for already-due
source timers without advancing the source model. If a starved source sequence
later decodes an event older than published audio, only its optional audio copy
is clamped; the late count and maximum delay are logged. Guest registers, FIFO
reads, timer state and IRQ behavior remain controlled by the existing models.

Use QEMU's `-d unimp` log to inspect `MA2->MA5` / `MA3->MA5` note, upload,
unsupported, approximation, invalid-command and retiming counters. A translation
error disables only the helper. Advancing more than the bounded PCM capacity in
one helper catch-up also selects fallback; run at a pace the audio helper can
follow.

DLL-free golden command tests can be run from the source directory:

```sh
python -m unittest discover -s tests -p 'test_ma_hw_translate.py' -v
```

Build the helper with an i686 MinGW compiler:

```sh
i686-w64-mingw32-gcc -O2 -std=c11 -Wall -Wextra -municode \
  native/qemu/msm5xxx-ma-hw-helper.c -o msm5xxx-ma-hw-helper.exe
```

The helper deliberately terminates its own process on quit instead of
unloading the DLL. Use the matching helper and emulator protocol version.
