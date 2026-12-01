# Optional MA-7 audio on Android

The Android renderer loads the owner's `libM7_EmuSmw7.so` **inside the spawned
QEMU process**, not the Java/Python app process. The built-in chip models remain
responsible for every guest read, interrupt, FIFO status and deadline. The
optional library receives a translated copy of writes and supplies PCM only.
No JNI player function, wave thread, or sound-file player is started.

## Use

1. Open app settings → **MA-7 audio** → **Import libM7_EmuSmw7.so**. Select your
   aarch64 library with the system picker. Import validates the ELF architecture
   and all eight `Hw_*` exports without executing it.
2. Optionally choose **Import MA-5 voices**. This accepts a raw 16 KiB MA-5 voice
   ROM, or the supported version of your `M5_EmuHw.dll` as a data source. The DLL
   is never executed on Android. Unknown DLL versions are rejected; import a
   separately extracted raw ROM for those versions.
3. Enable **Use MA-7 sound library**, then restart the emulation session.

Without the MA-5 ROM, uploaded FM voices still work and missing ROM-based voices
use an explicitly counted synthesized fallback. This is audible as a simpler
instrument sound. The MA-7 ROM is not an interchangeable MA-5 voice bank. The
translation is approximate for waveforms, envelope attacks, some gain curves,
modulation and streaming predictor state. The stderr `MA-7 mapping:` report
counts approximations, unsupported commands and missing source data.

### Translation fidelity

The translator initializes the MA-7 extra-channel volume to unity. Leaving its
reset value active adds an unintended attenuation stage even when master,
engine, and channel volumes are already set. MA-5 channel-pan mode ignores the
voice's stored pan value; the translation uses a neutral MA-7 voice pan in that
mode. Fixed voice pan and the MA-5 no-pan bypass retain their separate meanings.
These rules apply to FM and WT voices and prevent a centered source from
becoming a left-only output.

WT descriptors preserve the source SR, RR/DR, and AR/SL byte order. Reordering
those bytes changes an immediate-attack sample into a zero-attack voice and can
make a valid sample silent. FM attack corrections update at voice and pitch
commits. WT key-scaling corrections update at voice selection and key-on;
live WT pitch changes retain the last baked envelope rates so they do not
reinitialize the ADPCM decoder. These corrections do not add a sample
processing loop or alter guest register state. Exact transport and note timing
do not imply identical FM waveforms, modulation, filter response, or control
interpolation between the two engines.

The target tremolo mode preserves each operator's AM depth, rather than applying
its reset depth override. Channel HOLD is repacked into the target HOLD bit,
and the three-bit modulation depth retains its source encoding. MA-2-derived
traffic uses these same rules without a device-specific gain adjustment.

The source filter selector distinguishes FM mode 2 from WT mode 3. Filter phase
reset follows the source reset flag, and the source cutoff offset is folded
into the five cutoff stages before clamping to the target range. Filter kernels
and some per-operator filtering topologies still differ between the engines.

Files are copied into app-private `noBackupFilesDir/ma7`. Native-code imports
are made read-only before their first content write through the already-open
file descriptor, validated after closing it, and installed under their SHA-256
name. Existing native-code files are never overwritten in place. Settings apply
to the next QEMU session. No user library or voice ROM is included in the public
source or downloaded by the app.

## Loading and the Android sandbox

The project targets SDK 35 and continues to launch the packaged
`libqemu-system-arm.so` from `ApplicationInfo.nativeLibraryDir`. It does not copy
an executable into `files/` and call `execve()` there.

Android 10's target-29 restriction concerns `execve()` from the app data
directory, and writable executable mappings/text relocations. It is not a
blanket prohibition on loading a read-only position-independent shared library.
The AOSP untrusted-app policy has distinct `execute` and `execute_no_trans`
permissions. The native loader uses `android_dlopen_ext` with a read-only,
validated file descriptor, `RTLD_NOW | RTLD_LOCAL`, and the original private
path. It rejects writable-executable segments and text relocations. This is the
normal unrooted Android 13 design; OEM policy or dependency restrictions may
still reject a particular library.

If private-file loading is denied, build a **private APK** with the same
user-owned library packaged in the APK:

```sh
# From android/, after rebuilding QEMU and preparing the normal runtime:
MSM5XXX_MA7_LIBRARY=/absolute/path/libM7_EmuSmw7.so \
  gradle --offline :app:assembleDebug
```

`prepare_ma7_library.py` validates and stages the selected file only into the
ignored generated `ma7-jniLibs/arm64-v8a/` directory. Without that explicit variable,
it removes the prior optional staging file so a later ordinary build cannot
accidentally include it. `useLegacyPackaging=true` and
`android:extractNativeLibs=true` let the installer put the packaged library in
`nativeLibraryDir`. The app passes that installer-owned path as a fallback. The
bridge tries it after an imported-file load failure, or uses it directly when
there is no imported file. This requires neither root nor a lowered target SDK.
Do not redistribute an APK containing another party's private library.

The source XML policy for Android 14's read-only dynamic loading examples
specifically illustrates DEX/JAR/APK loading. This importer follows the same
read-only creation pattern for native code without treating that documentation
as proof that all native loaders use the same ART checks. An Android 13 result
does not certify a later device's page-size, linker or OEM policy.

Authoritative references:

- [Android 10 executable-code behavior](https://developer.android.com/about/versions/10/behavior-changes-10#execute-permission)
- [Android 13 untrusted-app neverallow policy](https://android.googlesource.com/platform/system/sepolicy/+/refs/heads/android13-qpr2-s7-release/prebuilts/api/33.0/private/app_neverallows.te)
- [AOSP untrusted-app shared library permissions](https://android.googlesource.com/platform/system/sepolicy/+/refs/heads/master/private/untrusted_app_all.te)
- [Android linker compatibility rules](https://android.googlesource.com/platform/bionic/+/HEAD/android-changes-for-ndk-developers.md)
- [Android 14 dynamic-code loading](https://developer.android.com/about/versions/14/behavior-changes-14#safer-dynamic-code-loading)

## Native rendering and resource behavior

The bridge's existing nonblocking event queue, private render thread, guest horizon,
bounded PCM ring and underrun fallback are retained. A callback renders exactly
to each translated register timestamp before issuing `Hw_WriteReg`. Equal-time
writes preserve their order. Native status and IRQ callbacks never enter the
guest model.

The native engine runs at **48,000 Hz** in blocks of at most **480 frames**, split
at register-event boundaries. This avoids the library's internal sample-rate
conversion. `Hw_Generate` provides separate signed-16 left and right arrays;
they are interleaved and converted to the existing **44,100 Hz** app transport by
an allocation-free integer area resampler. It has no accumulating timing drift,
but it is a small low-pass approximation rather than a band-limited converter;
high-frequency attenuation/aliasing differs from the library's original SRC.
A future higher-quality resampler can replace this seam without touching guest
emulation. The translator keeps the native sequencer/timers disabled, implements
MA-5 command scheduling, and leaves the unused native DSP2 program stopped.
The ordinary dry/master DSP stage remains active.

When the guest is paused, the render thread blocks on a condition variable. Before the first note in a
fresh native instance, with no pending commands or sound state, it advances the output timeline using zeros and makes no native Generate
calls. After any note, normal release or DAMP is **not** accepted as proof of
silence: the library applies pending envelope transitions inside Generate. A full native M00 reset also queues DAMP rather than proving that all
state has drained. The cumulative note counter therefore keeps generation
paced even after a guest reset, until the native instance is closed. This
avoids truncating tails or reviving pending state, but near-zero CPU after an
arbitrary completed ringtone is not proven. `Hw_GetInfo(4,0)` is not an FM/WT active-voice counter and is not used for
this decision.

The Android render thread is named `msm5-ma7` for per-thread profiling.
The `MA-7 mapping:` log reports native generation calls, native frames, skipped
idle frames and thread CPU nanoseconds spent in `Hw_Generate`. At a given
playback span, compare generation CPU seconds with native frames / 48000; then
profile the complete render thread and QEMU process to include translation/resampling
and emulation. These counters do not establish the Snapdragon 865 target of
15% of one big core. Verify that budget on the device before making it the
default. The feature is off by default.

## Settings and native interface

The shared Python `ma_hw_backend` object accepts:

```json
{
  "ma7": "/private/path/libM7_EmuSmw7.so",
  "ma7_fallback": "/installer/nativeLibraryDir/libM7_EmuSmw7.so",
  "ma5_rom": "/private/path/voices.bin"
}
```

Only `ma7` is required. `ma7_fallback` and `ma5_rom` are optional. Do not combine
these fields with the desktop helper/Wine backend. The machine properties are
`ma7-hw-so`, `ma7-hw-fallback-so` and `ma7-ma5-rom`, respectively. The MA-2/MA-3
adapters already generate canonical MA-5 traffic, so the same backend serves
all three generations.

The native bridge constructor is:

```c
MSM5xxxMAHwBridge *msm5xxx_ma_hw_new_ma7(
    const char *library, const char *packaged_fallback,
    const char *ma5_rom, unsigned output_rate, uint64_t origin_ns);
```

The feature is compiled on Android. For the portable native test host, define
`MSM5XXX_MA7_NATIVE`. Production always validates `EM_AARCH64`; the separate
`MSM5XXX_MA7_TEST_MACHINE=62` compilation is solely for x86-64 fake-library tests
and must not be used in an APK. The loader serializes ownership because the
library is a process-wide singleton. All hardware calls and termination occur
on the render render thread.

Malformed ELF, missing exports, load/init failure, invalid translation, queue
errors, detected slow generation and PCM underruns leave the built-in renderer
available. Failed reads do not overwrite the caller's fallback PCM. A returning
Generate call taking more than 500 ms disables the backend. There is no safe
way to recover an arbitrary native crash or an indefinitely blocked call inside
this in-process ABI: a crash can terminate QEMU and a blocked native function can
prevent clean render-thread teardown. Export validation proves structure, not that an
arbitrary library is safe. This constraint is inherent to the requested
in-process integration; it is not hidden by a signal-handler recovery attempt.

## Rebuild and verify

These are native changes. Rebuild QEMU, then prepare the runtime and build the
app using the existing Android instructions. `stage_qemu_source.sh` includes
both new C modules and their headers in the copied sources and hash manifest;
Android linkage includes `-ldl`. Python-only source staging is insufficient.

Without a device:

```sh
python -m unittest discover -s tests -p 'test_ma7_native.py' -v
python -m unittest discover -s tests -p 'test_ma_hw_bridge.py' -v
python -m unittest discover -s tests -p 'test_ma_hw_settings.py' -v
MSM5XXX_MA7_LIBRARY=/absolute/path/libM7_EmuSmw7.so \
  python -m unittest discover -s tests -p 'test_ma7_native.py' -v
```

The optional library test checks the supplied ELF without executing a foreign
architecture. Fake-library tests execute the production native loader,
translator and asynchronous bridge. Device testing must still verify audible
output, native dependency resolution, private-file and packaged loading,
background pause/resume, sustained CPU/temperature and release tails.
