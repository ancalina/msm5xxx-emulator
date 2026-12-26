# Battery level

The native Linux, Windows, macOS, Android and iOS settings offer **Battery level**.
Choose **Default** to preserve the configured ADC input, normally exactly `0xc2`.
An explicit hardware ADC override is also preserved. A percentage
from 0 through 100 changes the ADC input live; the phone draws its own battery
icon and handles its own warnings and shutdown. No display overlay is added.
A dedicated native input selects the battery mux from the matched reader code.
Other ADC channels retain their configured input. Default clears that override.
Unsupported phones retain their existing ADC behavior.

The saved backend setting is `battery_level`: integer `-1` for Default, or
`0..100`. A running desktop session also accepts `session.battery` with an
optional `level` parameter. Omitting it returns `{supported, level, raw, pending,
error}`. This session method does not change the saved default. `settings.set`
persists the setting and applies it to the process's running session. Native
apps propagate settings changes to their open phones.

## Firmware conversion

Admission matches complete Thumb battery-icon update bodies and a closed SBI
ADC reader. Call relocations and PC-relative literal displacements are
normalized; model names and whole-image identities do not select behavior.
Original and loaded source must agree. Calibration addresses must fall inside
the detected RAM.

The supported bar routines consume the firmware's sampled ADC byte. Their
initialized calibration supplies an empty threshold `E`, one-bar threshold
`B1`, and two-bar threshold `B2`. Strict upper comparisons are normalized by
subtracting one from `B1` and `B2`. Normal descending bars
are:

| ADC raw | Bars |
| --- | --- |
| `< E` | 0; firmware low-battery path |
| `E..B1` | 1 |
| `B1+1..B2` | 2 |
| `> B2` | 3 |

Six source-matched images use `<= E` for empty and `E+1..B1` for one bar.
The mapping uses `E-1` in both cases, below either empty comparison.

A rising transition uses the firmware's hysteresis and previous bar state.
The source-verified full cut `F` clears that hysteresis; the profile stores
its margin `M = F - B2 - 1`. Some routines rise one bar per update.
Two matched routines also have a source-qualified producer that adds a load
correction before averaging 15 samples. The emulator reads its adjacent raw
and corrected samples, subtracts that correction from all three thresholds,
and uses the same mapping below. Uninitialized or clipped samples remain
pending until an unclipped conversion is available. This firmware can take
about 150 seconds to publish a changed average.
Four matched routines use a ten-sample ring filter. Its branch bounds are
`ADC-10..ADC+10`, so their proven empty/full ADC endpoints include ten more
counts on each side. Inputs stay within the sampler's valid range `90..245`.
The emulator reads these actual firmware calibration bytes through the existing QEMU monitor; it does not
replace calibration, cached readings, bar state, or guest code.
Non-default levels follow calibration live; stable mappings do not cause
repeated ADC writes. Default does not poll calibration or override ADC.

These routines do not provide a capacity percentage or a proven millivolt
conversion. The documented linear capacity default is therefore:

```
low = E - 1 - adc_low_margin
full = B2 + M + 1 + adc_high_margin
raw = low + floor(((full - low) * level + 50) / 100)
```

Both ADC margins are zero except for the matched ring filter, where each is ten.

For example, X120's initialized curve `E=174, B1=190, B2=200, M=13` maps
`0 -> 173`, `50 -> 194`, and `100 -> 214`. Its separate boot check shuts down
below raw `156`. Runtime low-battery handling uses its calibrated threshold.

A further closed three-bar policy stores a live rising margin of 8 or 13.
Its producer adds a source-owned correction `C` from five flag bytes and cached
query 18: `C = 2*bias2 + (gate && !inhibit ? (mode ? 2 : 4) : 0) + 5*bias5`,
plus 2 for query 18 in 86–95 or 4 for query 18 at least 96 when mode is set.
Flags mean nonzero; no physical meaning is inferred for them. The endpoints are
`E-1-C` and `B2+margin+1-C`, bounded to raw 90–255. The uncorrected full endpoint
must also fit in a byte. Uninitialized margins or unreachable endpoints stay
pending. Complete producer, sampler, query getter/setter and bar bodies, their
call edges and shared literals qualify this policy. Its ten-sample window
(three below empty) and outlier selection can retain history after a live change.
Default still uses raw 0xc2 without reading calibration or source flags.

The firmware may average samples or debounce warnings. A non-default setting
waits until the firmware initializes a valid curve;
`pending` reports that state. Default never waits for calibration. Monitor
writes require native readback. Invalid levels, calibration reads, and native
errors are rejected or reported. An empty battery can make the firmware turn
itself off; raising the input does not bypass the firmware's power state.

The source-qualified DC0 ADC consumer uses an eleven-step indicator. Its existing
full-battery default remains `0xff`. The guest computes
`S = min(255, floor((raw - minimum) * 255 / span))`, or zero when
`raw <= minimum`. Its active load correction adds the guest's cached correction
only above `S=200`, with saturation at 255; a six-sample window averages these
values. The indicator is `clamp(11-floor((255-S)/4), 0, 11)` above or equal to
237, and `clamp(7-floor((237-S)/2), 0, 11)` below 237.

The setting selects the nearest indicator step to `11*level/100`, then chooses
the highest raw byte producing that step. At zero it prefers the guest's soft
warning band `200 < S < 222`, or the critical band `S <= 200` if necessary.
Calibration and load correction are read live. A currently unattainable step
remains pending. The firmware owns its warning hold: after a low warning the
indicator can remain empty until the scaled input reaches 233. These are scaled
ADC values, not proven millivolts or a physical capacity estimate.

The queued PMIC interface at `0x03000a00` also qualifies complete scaled getters,
ADC descriptor readers, conversion engines and four-bar consumers. The logical
battery channel is 1; its six-byte firmware descriptor supplies the physical
channel and mode. The native input matches PMIC register `0x30 & 0x7e`, so other
ADC channels and the legacy SBI interface keep their configured inputs. Default
keeps `0xc2`. The descriptor must select a physical conversion; cached or invalid
descriptors and an uninitialized or unreachable calibration remain pending.

SBI completion bit 16 and periodic timer bit 9 share the A80 status word.
Reading or acknowledging either preserves the other, including subword access.

For `S = min(255, floor((raw-E)*255/span))` above `E`, and zero otherwise,
the source-qualified scaled empty/full bounds give ADC endpoints
`E + floor(empty*span/255)` and `E + ceil(full*span/255)`. Levels interpolate
linearly between those endpoints. Bounds are 172/202 for the common consumer,
170/202 for its lower-warning variant, 168/203 and 177/203 for two other
consumers, 181/209 for the veneer-linked consumer, and 165/216 for the table
consumer across its four source configurations. These are voltage defaults,
not a proven electrochemical capacity curve. Firmware averaging, warnings and
power-off behavior remain active.

A separately closed cached-ADC producer uses logical channel 0 and a six-row,
five-column compensation table. The live load band and activity flags select
the row; its first matching cut supplies the signed correction to row zero.
An independent producer flag can increment the sample by one before correction.
The setting enumerates valid ADC bytes to invert that exact computation, then
interpolates between row zero's empty cut minus one and full cut, choosing the
nearest attainable corrected quantity. Compensation can leave integer gaps. With the
observed table and inactive load band these endpoints are 178 and 183; 50 maps
to 181. Default still removes the override and reads 194. Uninitialized tables,
invalid descriptors and unreachable endpoints remain pending. No millivolt or
physical capacity conversion is claimed. The firmware retains its averaging,
warning hysteresis and low-input handling; changing the ADC cannot restart a
firmware that has stopped sampling.

In the verified cached consumer, restoring Default updates the ADC and cache to
194 while the empty icon remains latched by the firmware's discharge hysteresis.
Saturated icon cuts remain pending until their valid ADC range is proven live.

## PMIC inputs

The legacy and early SBI controllers, queued SBI and DC0 use one PMIC input
model. Each port keeps its own serial protocol and register state. Reset clears
the selected DC0 channel and transient bus state while retaining board inputs.

On DC0, register `0x31` selects a mux from the firmware's channel table.
Register `0x32` supplies the sample. For the eleven-step consumer, only the
identified battery mux receives the full default or live **Battery level**
updates. Unrelated channels keep `board-adc-value`, normally `0xc2`.

A boot check or battery gauge can also identify a battery mux without a
calibrated curve. With the nominal board input that mux reads `0xff`.
Where a separate charger classifier and battery average share the reader,
the charger mux reads within the disconnected band derived from its lower
threshold. Other channels keep the board input. An explicit non-default
board sample overrides these uncalibrated defaults.

The machine property `dc0-board-adc-mux` restricts `dc0-board-adc-value` to
one channel. It requires both ADC values and a mux distinct from any fixed
`dc0-battery-mux`. Omitting the restriction keeps the previous bus-wide
sample on every channel except the fixed battery input.
