#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$ROOT/qemu_build_inputs.env"

if [ "$#" -ne 2 ]; then
    echo "usage: $0 QEMU_ARCHIVE OUTPUT_DIR" >&2
    exit 2
fi

ARCHIVE=$1
OUTPUT=$2
PATCH="$ROOT/qemu-10.2.1-cpu-clock-stop.patch"
CFI02_PATCH="$ROOT/qemu-10.2.1-cfi02-write-while-suspended.patch"
CFI01_SHARP_PCR_PATCH="$ROOT/qemu-10.2.1-cfi01-sharp-pcr.patch"
CFI01_W18_PATCH="$ROOT/qemu-10.2.1-cfi01-w18.patch"
CFI01_BOOT_PAGE_PATCH="$ROOT/qemu-10.2.1-cfi01-boot-page.patch"
DSOUND_PATCH="$ROOT/qemu-10.2.1-dsound-playback-only.patch"
ARM_NOR_INSTRUCTIONS_PATCH="$ROOT/qemu-10.2.1-arm-nor-instructions.patch"
ARM_LEGACY_ALIGNMENT_PATCH="$ROOT/qemu-10.2.1-arm-legacy-alignment.patch"
MACHINE="$ROOT/msm5xxx-poc.c"
AUDIO_REQUEST_CORE="$ROOT/msm5xxx-audio-request.c"
BOOT_UPLOAD_HEADER="$ROOT/msm5xxx-boot-upload.h"
AUDIO_REQUEST_HEADER="$ROOT/msm5xxx-audio-request.h"
MA2_CORE="$ROOT/msm5xxx-ma2-audio.c"
MA2_HEADER="$ROOT/msm5xxx-ma2-audio.h"
MA3_CORE="$ROOT/msm5xxx-ma3-audio.c"
MA3_HEADER="$ROOT/msm5xxx-ma3-audio.h"
MA3_RENDER_CORE="$ROOT/msm5xxx-ma3-render.c"
MA3_RENDER_HEADER="$ROOT/msm5xxx-ma3-render.h"
MA3_STREAM_CORE="$ROOT/msm5xxx-ma3-stream.c"
MA3_STREAM_HEADER="$ROOT/msm5xxx-ma3-stream.h"
AUDIO_SYNTH_CORE="$ROOT/msm5xxx-audio-synth.c"
AUDIO_SYNTH_HEADER="$ROOT/msm5xxx-audio-synth.h"
MA5_CORE="$ROOT/msm5xxx-ma5-audio.c"
MA5_HEADER="$ROOT/msm5xxx-ma5-audio.h"
MA5_GAIN_CORE="$ROOT/msm5xxx-ma5-gain.c"
MA5_GAIN_HEADER="$ROOT/msm5xxx-ma5-gain.h"
MA5_WT_CORE="$ROOT/msm5xxx-ma5-wt-engine.c"
MA5_WT_HEADER="$ROOT/msm5xxx-ma5-wt-engine.h"
MA5_FM_VOICE_CORE="$ROOT/msm5xxx-ma5-fm-voice.c"
MA5_FM_VOICE_HEADER="$ROOT/msm5xxx-ma5-fm-voice.h"
MA5_OPERATOR_CORE="$ROOT/msm5xxx-ma5-operator.c"
MA5_OPERATOR_HEADER="$ROOT/msm5xxx-ma5-operator.h"
MA5_WAVEFORM_CORE="$ROOT/msm5xxx-ma5-waveform.c"
MA5_WAVEFORM_HEADER="$ROOT/msm5xxx-ma5-waveform.h"
MA5_PCM_QUEUE_CORE="$ROOT/msm5xxx-ma5-pcm-queue.c"
MA5_PCM_QUEUE_HEADER="$ROOT/msm5xxx-ma5-pcm-queue.h"
MA5_RATECONV_CORE="$ROOT/msm5xxx-ma5-rateconv.c"
MA5_RATECONV_HEADER="$ROOT/msm5xxx-ma5-rateconv.h"
MA5_PCM_OUTPUT_CORE="$ROOT/msm5xxx-ma5-pcm-output.c"
MA5_PCM_OUTPUT_HEADER="$ROOT/msm5xxx-ma5-pcm-output.h"
MA_HW_CORE="$ROOT/msm5xxx-ma-hw-bridge.c"
MA_HW_HEADER="$ROOT/msm5xxx-ma-hw-bridge.h"
MA_HW_PROTOCOL="$ROOT/msm5xxx-ma-hw-protocol.h"
MA_HW_TRANSLATE_CORE="$ROOT/msm5xxx-ma-hw-translate.c"
MA_HW_TRANSLATE_HEADER="$ROOT/msm5xxx-ma-hw-translate.h"
MA2_HW_TRANSLATE_CORE="$ROOT/msm5xxx-ma2-hw-translate.c"
MA2_HW_TRANSLATE_HEADER="$ROOT/msm5xxx-ma2-hw-translate.h"
MA3_HW_TRANSLATE_CORE="$ROOT/msm5xxx-ma3-hw-translate.c"
MA3_HW_TRANSLATE_HEADER="$ROOT/msm5xxx-ma3-hw-translate.h"
MA7_NATIVE_CORE="$ROOT/msm5xxx-ma7-native.c"
MA7_NATIVE_HEADER="$ROOT/msm5xxx-ma7-native.h"
MA7_HW_TRANSLATE_CORE="$ROOT/msm5xxx-ma7-hw-translate.c"
MA7_HW_TRANSLATE_HEADER="$ROOT/msm5xxx-ma7-hw-translate.h"
SMALL_NAND_CORE="$ROOT/msm5xxx-small-page-nand.c"
SPI_NV_CORE="$ROOT/msm5xxx-spi-nv.c"
PMIC_SERIAL_CORE="$ROOT/msm5xxx-pmic-serial.c"
PMIC_SERIAL_HEADER="$ROOT/msm5xxx-pmic-serial.h"
SMALL_NAND_HEADER="$ROOT/msm5xxx-small-page-nand.h"
SPI_NV_HEADER="$ROOT/msm5xxx-spi-nv.h"
BOOT_NAND_CORE="$ROOT/msm5xxx-boot-nand.c"
BOOT_CONTROL_CORE="$ROOT/msm5xxx-boot-control.c"
BOOT_NAND_HEADER="$ROOT/msm5xxx-boot-nand.h"
BOOT_CONTROL_HEADER="$ROOT/msm5xxx-boot-control.h"
BOOT_LCD_PORTS_HEADER="$ROOT/msm5xxx-boot-lcd-ports.h"
TIMER_IRQ_CORE="$ROOT/msm5xxx-timer-irq.c"
IRQ_CORE="$ROOT/msm5xxx-irq.c"
TIMER_IRQ_HEADER="$ROOT/msm5xxx-timer-irq.h"
GPIO_IRQ_HEADER="$ROOT/msm5xxx-gpio-irq.h"
IRQ_HEADER="$ROOT/msm5xxx-irq.h"
UART_CORE="$ROOT/msm5xxx-uart.c"
UIM_CORE="$ROOT/msm5xxx-uim.c"
UART_HEADER="$ROOT/msm5xxx-uart.h"
UIM_HEADER="$ROOT/msm5xxx-uim.h"
PROTECTED_NOR_CORE="$ROOT/msm5xxx-protected-nor.c"
BOOT_STATUS_NOR_CORE="$ROOT/msm5xxx-boot-status-nor.c"
PROTECTED_NOR_HEADER="$ROOT/msm5xxx-protected-nor.h"
BOOT_STATUS_NOR_HEADER="$ROOT/msm5xxx-boot-status-nor.h"
MDOCPLUS_CORE="$ROOT/msm5xxx-mdocplus.c"
MDOCPLUS_HEADER="$ROOT/msm5xxx-mdocplus.h"
COMPANION_LINK_CORE="$ROOT/msm5xxx-companion-link.c"
COMPANION_LINK_HEADER="$ROOT/msm5xxx-companion-link.h"
RF_SYNTH_CORE="$ROOT/msm5xxx-rf-synth.c"
RF_SYNTH_HEADER="$ROOT/msm5xxx-rf-synth.h"
RF_SYNTH_DEVICE_CORE="$ROOT/msm5xxx-rf-synth-device.c"
RF_SYNTH_DEVICE_HEADER="$ROOT/msm5xxx-rf-synth-device.h"
SEARCH2_CORE="$ROOT/msm5xxx-search2.c"
SEARCH2_HEADER="$ROOT/msm5xxx-search2.h"
TONE_CORE="$ROOT/msm5xxx-tone.c"
TONE_HEADER="$ROOT/msm5xxx-tone.h"
DISPLAY_FAST_CORE="$ROOT/msm5xxx-display-fast.c"
DISPLAY_FAST_HEADER="$ROOT/msm5xxx-display-fast.h"
DISPLAY_PACKED2_CORE="$ROOT/msm5xxx-display-packed2.c"
DISPLAY_PACKED2_HEADER="$ROOT/msm5xxx-display-packed2.h"
DISPLAY_BRIDGE_CORE="$ROOT/msm5xxx-display-bridge.c"
DISPLAY_BRIDGE_HEADER="$ROOT/msm5xxx-display-bridge.h"
TRANSPORT="$ROOT/../../src/msm5xxx_emulator/qemu/transport.py"

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

check_sha256() {
    expected=$1
    file=$2
    actual=$(sha256 "$file")
    if [ "$actual" != "$expected" ]; then
        echo "unexpected SHA-256: $file" >&2
        exit 1
    fi
}

for file in "$ARCHIVE" "$PATCH" "$CFI02_PATCH" "$CFI01_SHARP_PCR_PATCH" "$CFI01_W18_PATCH" "$CFI01_BOOT_PAGE_PATCH" "$DSOUND_PATCH" "$ARM_LEGACY_ALIGNMENT_PATCH" "$ARM_NOR_INSTRUCTIONS_PATCH" "$MACHINE" "$BOOT_UPLOAD_HEADER" \
        "$AUDIO_REQUEST_CORE" "$AUDIO_REQUEST_HEADER" \
        "$MA2_CORE" "$MA2_HEADER" \
        "$MA3_CORE" "$MA3_HEADER" "$MA3_RENDER_CORE" "$MA3_RENDER_HEADER" \
        "$MA3_STREAM_CORE" "$MA3_STREAM_HEADER" \
        "$AUDIO_SYNTH_CORE" "$AUDIO_SYNTH_HEADER" \
        "$MA5_CORE" "$MA5_HEADER" "$MA5_GAIN_CORE" "$MA5_GAIN_HEADER" \
        "$MA5_WT_CORE" "$MA5_WT_HEADER" "$MA5_PCM_QUEUE_CORE" \
        "$MA5_FM_VOICE_CORE" "$MA5_FM_VOICE_HEADER" \
        "$MA5_OPERATOR_CORE" "$MA5_OPERATOR_HEADER" \
        "$MA5_WAVEFORM_CORE" "$MA5_WAVEFORM_HEADER" \
        "$MA5_PCM_QUEUE_HEADER" "$MA5_RATECONV_CORE" "$MA5_RATECONV_HEADER" \
        "$MA5_PCM_OUTPUT_CORE" "$MA5_PCM_OUTPUT_HEADER" \
        "$MA_HW_CORE" "$MA_HW_HEADER" "$MA_HW_PROTOCOL" \
        "$MA_HW_TRANSLATE_CORE" \
        "$MA_HW_TRANSLATE_HEADER" \
        "$MA2_HW_TRANSLATE_CORE" \
        "$MA2_HW_TRANSLATE_HEADER" \
        "$MA3_HW_TRANSLATE_CORE" \
        "$MA3_HW_TRANSLATE_HEADER" \
        "$MA7_NATIVE_CORE" \
        "$MA7_NATIVE_HEADER" \
        "$MA7_HW_TRANSLATE_CORE" \
        "$MA7_HW_TRANSLATE_HEADER" \
        "$SMALL_NAND_CORE" "$SMALL_NAND_HEADER" \
        "$BOOT_NAND_CORE" "$BOOT_NAND_HEADER" \
        "$BOOT_CONTROL_CORE" "$BOOT_CONTROL_HEADER" \
        "$BOOT_LCD_PORTS_HEADER" \
        "$TIMER_IRQ_CORE" "$TIMER_IRQ_HEADER" "$GPIO_IRQ_HEADER" \
        "$IRQ_CORE" "$IRQ_HEADER" \
        "$UART_CORE" "$UART_HEADER" \
        "$UIM_CORE" "$UIM_HEADER" \
        "$SPI_NV_CORE" "$SPI_NV_HEADER" \
        "$PROTECTED_NOR_CORE" "$PROTECTED_NOR_HEADER" \
        "$RF_SYNTH_CORE" \
        "$RF_SYNTH_HEADER" \
        "$RF_SYNTH_DEVICE_CORE" \
        "$RF_SYNTH_DEVICE_HEADER" \
        "$BOOT_STATUS_NOR_CORE" "$BOOT_STATUS_NOR_HEADER" \
        "$MDOCPLUS_CORE" "$MDOCPLUS_HEADER" \
        "$COMPANION_LINK_CORE" "$COMPANION_LINK_HEADER" \
        "$DISPLAY_FAST_CORE" "$DISPLAY_FAST_HEADER" "$DISPLAY_PACKED2_CORE" "$DISPLAY_PACKED2_HEADER" "$DISPLAY_BRIDGE_CORE" "$DISPLAY_BRIDGE_HEADER" \
        "$SEARCH2_CORE" "$SEARCH2_HEADER" "$TONE_CORE" "$TONE_HEADER" "$TRANSPORT"; do
    if [ ! -f "$file" ]; then
        echo "missing build input: $file" >&2
        exit 1
    fi
done
# Derive local source hashes; upstream archive and patch pins remain committed.
MSM5XXX_MACHINE_SHA256=$(sha256 "$MACHINE")
MSM5XXX_BOOT_UPLOAD_HEADER_SHA256=$(sha256 "$BOOT_UPLOAD_HEADER")
MSM5XXX_AUDIO_REQUEST_CORE_SHA256=$(sha256 "$AUDIO_REQUEST_CORE")
MSM5XXX_MA2_CORE_SHA256=$(sha256 "$MA2_CORE")
MSM5XXX_AUDIO_REQUEST_HEADER_SHA256=$(sha256 "$AUDIO_REQUEST_HEADER")
MSM5XXX_MA2_HEADER_SHA256=$(sha256 "$MA2_HEADER")
MSM5XXX_MA3_CORE_SHA256=$(sha256 "$MA3_CORE")
MSM5XXX_MA3_HEADER_SHA256=$(sha256 "$MA3_HEADER")
MSM5XXX_MA3_RENDER_CORE_SHA256=$(sha256 "$MA3_RENDER_CORE")
MSM5XXX_MA3_RENDER_HEADER_SHA256=$(sha256 "$MA3_RENDER_HEADER")
MSM5XXX_MA3_STREAM_CORE_SHA256=$(sha256 "$MA3_STREAM_CORE")
MSM5XXX_MA3_STREAM_HEADER_SHA256=$(sha256 "$MA3_STREAM_HEADER")
MSM5XXX_AUDIO_SYNTH_CORE_SHA256=$(sha256 "$AUDIO_SYNTH_CORE")
MSM5XXX_AUDIO_SYNTH_HEADER_SHA256=$(sha256 "$AUDIO_SYNTH_HEADER")
MSM5XXX_MA5_CORE_SHA256=$(sha256 "$MA5_CORE")
MSM5XXX_MA5_HEADER_SHA256=$(sha256 "$MA5_HEADER")
MSM5XXX_MA5_GAIN_CORE_SHA256=$(sha256 "$MA5_GAIN_CORE")
MSM5XXX_MA5_GAIN_HEADER_SHA256=$(sha256 "$MA5_GAIN_HEADER")
MSM5XXX_MA5_WT_CORE_SHA256=$(sha256 "$MA5_WT_CORE")
MSM5XXX_MA5_WT_HEADER_SHA256=$(sha256 "$MA5_WT_HEADER")
MSM5XXX_MA5_FM_VOICE_CORE_SHA256=$(sha256 "$MA5_FM_VOICE_CORE")
MSM5XXX_MA5_FM_VOICE_HEADER_SHA256=$(sha256 "$MA5_FM_VOICE_HEADER")
MSM5XXX_MA5_OPERATOR_CORE_SHA256=$(sha256 "$MA5_OPERATOR_CORE")
MSM5XXX_MA5_OPERATOR_HEADER_SHA256=$(sha256 "$MA5_OPERATOR_HEADER")
MSM5XXX_MA5_WAVEFORM_CORE_SHA256=$(sha256 "$MA5_WAVEFORM_CORE")
MSM5XXX_MA5_WAVEFORM_HEADER_SHA256=$(sha256 "$MA5_WAVEFORM_HEADER")
MSM5XXX_MA5_PCM_QUEUE_CORE_SHA256=$(sha256 "$MA5_PCM_QUEUE_CORE")
MSM5XXX_MA5_PCM_QUEUE_HEADER_SHA256=$(sha256 "$MA5_PCM_QUEUE_HEADER")
MSM5XXX_MA5_RATECONV_CORE_SHA256=$(sha256 "$MA5_RATECONV_CORE")
MSM5XXX_MA5_RATECONV_HEADER_SHA256=$(sha256 "$MA5_RATECONV_HEADER")
MSM5XXX_MA5_PCM_OUTPUT_CORE_SHA256=$(sha256 "$MA5_PCM_OUTPUT_CORE")
MSM5XXX_MA5_PCM_OUTPUT_HEADER_SHA256=$(sha256 "$MA5_PCM_OUTPUT_HEADER")
MSM5XXX_MA_HW_CORE_SHA256=$(sha256 "$MA_HW_CORE")
MSM5XXX_MA_HW_HEADER_SHA256=$(sha256 "$MA_HW_HEADER")
MSM5XXX_MA_HW_PROTOCOL_SHA256=$(sha256 "$MA_HW_PROTOCOL")
MSM5XXX_MA_HW_TRANSLATE_CORE_SHA256=$(sha256 "$MA_HW_TRANSLATE_CORE")
MSM5XXX_MA_HW_TRANSLATE_HEADER_SHA256=$(sha256 "$MA_HW_TRANSLATE_HEADER")
MSM5XXX_MA2_HW_TRANSLATE_CORE_SHA256=$(sha256 "$MA2_HW_TRANSLATE_CORE")
MSM5XXX_MA2_HW_TRANSLATE_HEADER_SHA256=$(sha256 "$MA2_HW_TRANSLATE_HEADER")
MSM5XXX_MA3_HW_TRANSLATE_CORE_SHA256=$(sha256 "$MA3_HW_TRANSLATE_CORE")
MSM5XXX_MA3_HW_TRANSLATE_HEADER_SHA256=$(sha256 "$MA3_HW_TRANSLATE_HEADER")
MSM5XXX_MA7_NATIVE_CORE_SHA256=$(sha256 "$MA7_NATIVE_CORE")
MSM5XXX_MA7_NATIVE_HEADER_SHA256=$(sha256 "$MA7_NATIVE_HEADER")
MSM5XXX_MA7_HW_TRANSLATE_CORE_SHA256=$(sha256 "$MA7_HW_TRANSLATE_CORE")
MSM5XXX_MA7_HW_TRANSLATE_HEADER_SHA256=$(sha256 "$MA7_HW_TRANSLATE_HEADER")
MSM5XXX_SMALL_NAND_CORE_SHA256=$(sha256 "$SMALL_NAND_CORE")
MSM5XXX_BOOT_NAND_CORE_SHA256=$(sha256 "$BOOT_NAND_CORE")
MSM5XXX_BOOT_CONTROL_CORE_SHA256=$(sha256 "$BOOT_CONTROL_CORE")
MSM5XXX_BOOT_NAND_HEADER_SHA256=$(sha256 "$BOOT_NAND_HEADER")
MSM5XXX_BOOT_CONTROL_HEADER_SHA256=$(sha256 "$BOOT_CONTROL_HEADER")
MSM5XXX_BOOT_LCD_PORTS_HEADER_SHA256=$(sha256 "$BOOT_LCD_PORTS_HEADER")
MSM5XXX_TIMER_IRQ_CORE_SHA256=$(sha256 "$TIMER_IRQ_CORE")
MSM5XXX_IRQ_CORE_SHA256=$(sha256 "$IRQ_CORE")
MSM5XXX_TIMER_IRQ_HEADER_SHA256=$(sha256 "$TIMER_IRQ_HEADER")
MSM5XXX_GPIO_IRQ_HEADER_SHA256=$(sha256 "$GPIO_IRQ_HEADER")
MSM5XXX_IRQ_HEADER_SHA256=$(sha256 "$IRQ_HEADER")
MSM5XXX_UART_CORE_SHA256=$(sha256 "$UART_CORE")
MSM5XXX_UIM_CORE_SHA256=$(sha256 "$UIM_CORE")
MSM5XXX_UART_HEADER_SHA256=$(sha256 "$UART_HEADER")
MSM5XXX_UIM_HEADER_SHA256=$(sha256 "$UIM_HEADER")
MSM5XXX_SPI_NV_CORE_SHA256=$(sha256 "$SPI_NV_CORE")
MSM5XXX_PMIC_SERIAL_CORE_SHA256=$(sha256 "$PMIC_SERIAL_CORE")
MSM5XXX_PMIC_SERIAL_HEADER_SHA256=$(sha256 "$PMIC_SERIAL_HEADER")
MSM5XXX_SMALL_NAND_HEADER_SHA256=$(sha256 "$SMALL_NAND_HEADER")
MSM5XXX_SPI_NV_HEADER_SHA256=$(sha256 "$SPI_NV_HEADER")
MSM5XXX_PROTECTED_NOR_CORE_SHA256=$(sha256 "$PROTECTED_NOR_CORE")
MSM5XXX_BOOT_STATUS_NOR_CORE_SHA256=$(sha256 "$BOOT_STATUS_NOR_CORE")
MSM5XXX_PROTECTED_NOR_HEADER_SHA256=$(sha256 "$PROTECTED_NOR_HEADER")
MSM5XXX_BOOT_STATUS_NOR_HEADER_SHA256=$(sha256 "$BOOT_STATUS_NOR_HEADER")
MSM5XXX_MDOCPLUS_CORE_SHA256=$(sha256 "$MDOCPLUS_CORE")
MSM5XXX_MDOCPLUS_HEADER_SHA256=$(sha256 "$MDOCPLUS_HEADER")
MSM5XXX_COMPANION_LINK_CORE_SHA256=$(sha256 "$COMPANION_LINK_CORE")
MSM5XXX_COMPANION_LINK_HEADER_SHA256=$(sha256 "$COMPANION_LINK_HEADER")
MSM5XXX_RF_SYNTH_DEVICE_HEADER_SHA256=$(sha256 "$RF_SYNTH_DEVICE_HEADER")
MSM5XXX_RF_SYNTH_DEVICE_CORE_SHA256=$(sha256 "$RF_SYNTH_DEVICE_CORE")
MSM5XXX_RF_SYNTH_HEADER_SHA256=$(sha256 "$RF_SYNTH_HEADER")
MSM5XXX_RF_SYNTH_CORE_SHA256=$(sha256 "$RF_SYNTH_CORE")
MSM5XXX_SEARCH2_CORE_SHA256=$(sha256 "$SEARCH2_CORE")
MSM5XXX_SEARCH2_HEADER_SHA256=$(sha256 "$SEARCH2_HEADER")
MSM5XXX_TONE_CORE_SHA256=$(sha256 "$TONE_CORE")
MSM5XXX_TONE_HEADER_SHA256=$(sha256 "$TONE_HEADER")
MSM5XXX_DISPLAY_FAST_CORE_SHA256=$(sha256 "$DISPLAY_FAST_CORE")
MSM5XXX_DISPLAY_FAST_HEADER_SHA256=$(sha256 "$DISPLAY_FAST_HEADER")
MSM5XXX_DISPLAY_PACKED2_CORE_SHA256=$(sha256 "$DISPLAY_PACKED2_CORE")
MSM5XXX_DISPLAY_PACKED2_HEADER_SHA256=$(sha256 "$DISPLAY_PACKED2_HEADER")
MSM5XXX_DISPLAY_BRIDGE_CORE_SHA256=$(sha256 "$DISPLAY_BRIDGE_CORE")
MSM5XXX_DISPLAY_BRIDGE_HEADER_SHA256=$(sha256 "$DISPLAY_BRIDGE_HEADER")
MSM5XXX_TRANSPORT_SHA256=$(sha256 "$TRANSPORT")

if [ -e "$OUTPUT" ]; then
    echo "output already exists: $OUTPUT" >&2
    exit 1
fi

check_sha256 "$QEMU_ARCHIVE_SHA256" "$ARCHIVE"
check_sha256 "$MSM5XXX_CPU_CLOCK_STOP_PATCH_SHA256" "$PATCH"
check_sha256 "$MSM5XXX_CFI02_PATCH_SHA256" "$CFI02_PATCH"
check_sha256 "$MSM5XXX_CFI01_SHARP_PCR_PATCH_SHA256" "$CFI01_SHARP_PCR_PATCH"
check_sha256 "$MSM5XXX_CFI01_W18_PATCH_SHA256" "$CFI01_W18_PATCH"
check_sha256 "$MSM5XXX_CFI01_BOOT_PAGE_PATCH_SHA256" "$CFI01_BOOT_PAGE_PATCH"
check_sha256 "$MSM5XXX_DSOUND_PATCH_SHA256" "$DSOUND_PATCH"
check_sha256 "$MSM5XXX_ARM_NOR_INSTRUCTIONS_PATCH_SHA256" "$ARM_NOR_INSTRUCTIONS_PATCH"
check_sha256 "$MSM5XXX_ARM_LEGACY_ALIGNMENT_PATCH_SHA256" "$ARM_LEGACY_ALIGNMENT_PATCH"
check_sha256 "$MSM5XXX_MACHINE_SHA256" "$MACHINE"
check_sha256 "$MSM5XXX_AUDIO_REQUEST_CORE_SHA256" "$AUDIO_REQUEST_CORE"
check_sha256 "$MSM5XXX_MA2_CORE_SHA256" "$MA2_CORE"
check_sha256 "$MSM5XXX_BOOT_UPLOAD_HEADER_SHA256" "$BOOT_UPLOAD_HEADER"
check_sha256 "$MSM5XXX_AUDIO_REQUEST_HEADER_SHA256" "$AUDIO_REQUEST_HEADER"
check_sha256 "$MSM5XXX_MA2_HEADER_SHA256" "$MA2_HEADER"
check_sha256 "$MSM5XXX_MA3_CORE_SHA256" "$MA3_CORE"
check_sha256 "$MSM5XXX_MA3_HEADER_SHA256" "$MA3_HEADER"
check_sha256 "$MSM5XXX_MA3_RENDER_CORE_SHA256" "$MA3_RENDER_CORE"
check_sha256 "$MSM5XXX_MA3_RENDER_HEADER_SHA256" "$MA3_RENDER_HEADER"
check_sha256 "$MSM5XXX_MA3_STREAM_CORE_SHA256" "$MA3_STREAM_CORE"
check_sha256 "$MSM5XXX_MA3_STREAM_HEADER_SHA256" "$MA3_STREAM_HEADER"
check_sha256 "$MSM5XXX_AUDIO_SYNTH_CORE_SHA256" "$AUDIO_SYNTH_CORE"
check_sha256 "$MSM5XXX_AUDIO_SYNTH_HEADER_SHA256" "$AUDIO_SYNTH_HEADER"
check_sha256 "$MSM5XXX_MA5_CORE_SHA256" "$MA5_CORE"
check_sha256 "$MSM5XXX_MA5_HEADER_SHA256" "$MA5_HEADER"
check_sha256 "$MSM5XXX_MA5_GAIN_CORE_SHA256" "$MA5_GAIN_CORE"
check_sha256 "$MSM5XXX_MA5_GAIN_HEADER_SHA256" "$MA5_GAIN_HEADER"
check_sha256 "$MSM5XXX_MA5_WT_CORE_SHA256" "$MA5_WT_CORE"
check_sha256 "$MSM5XXX_MA5_WT_HEADER_SHA256" "$MA5_WT_HEADER"
check_sha256 "$MSM5XXX_MA5_FM_VOICE_CORE_SHA256" "$MA5_FM_VOICE_CORE"
check_sha256 "$MSM5XXX_MA5_FM_VOICE_HEADER_SHA256" "$MA5_FM_VOICE_HEADER"
check_sha256 "$MSM5XXX_MA5_OPERATOR_CORE_SHA256" "$MA5_OPERATOR_CORE"
check_sha256 "$MSM5XXX_MA5_OPERATOR_HEADER_SHA256" "$MA5_OPERATOR_HEADER"
check_sha256 "$MSM5XXX_MA5_WAVEFORM_CORE_SHA256" "$MA5_WAVEFORM_CORE"
check_sha256 "$MSM5XXX_MA5_WAVEFORM_HEADER_SHA256" "$MA5_WAVEFORM_HEADER"
check_sha256 "$MSM5XXX_MA5_PCM_QUEUE_CORE_SHA256" "$MA5_PCM_QUEUE_CORE"
check_sha256 "$MSM5XXX_MA5_PCM_QUEUE_HEADER_SHA256" "$MA5_PCM_QUEUE_HEADER"
check_sha256 "$MSM5XXX_MA5_RATECONV_CORE_SHA256" "$MA5_RATECONV_CORE"
check_sha256 "$MSM5XXX_MA5_RATECONV_HEADER_SHA256" "$MA5_RATECONV_HEADER"
check_sha256 "$MSM5XXX_MA5_PCM_OUTPUT_CORE_SHA256" "$MA5_PCM_OUTPUT_CORE"
check_sha256 "$MSM5XXX_MA5_PCM_OUTPUT_HEADER_SHA256" "$MA5_PCM_OUTPUT_HEADER"
check_sha256 "$MSM5XXX_MA_HW_CORE_SHA256" "$MA_HW_CORE"
check_sha256 "$MSM5XXX_MA_HW_HEADER_SHA256" "$MA_HW_HEADER"
check_sha256 "$MSM5XXX_MA_HW_PROTOCOL_SHA256" "$MA_HW_PROTOCOL"
check_sha256 "$MSM5XXX_MA_HW_TRANSLATE_CORE_SHA256" "$MA_HW_TRANSLATE_CORE"
check_sha256 "$MSM5XXX_MA_HW_TRANSLATE_HEADER_SHA256" "$MA_HW_TRANSLATE_HEADER"
check_sha256 "$MSM5XXX_MA2_HW_TRANSLATE_CORE_SHA256" "$MA2_HW_TRANSLATE_CORE"
check_sha256 "$MSM5XXX_MA2_HW_TRANSLATE_HEADER_SHA256" "$MA2_HW_TRANSLATE_HEADER"
check_sha256 "$MSM5XXX_MA3_HW_TRANSLATE_CORE_SHA256" "$MA3_HW_TRANSLATE_CORE"
check_sha256 "$MSM5XXX_MA3_HW_TRANSLATE_HEADER_SHA256" "$MA3_HW_TRANSLATE_HEADER"
check_sha256 "$MSM5XXX_SMALL_NAND_CORE_SHA256" "$SMALL_NAND_CORE"
check_sha256 "$MSM5XXX_BOOT_NAND_CORE_SHA256" "$BOOT_NAND_CORE"
check_sha256 "$MSM5XXX_BOOT_CONTROL_CORE_SHA256" "$BOOT_CONTROL_CORE"
check_sha256 "$MSM5XXX_BOOT_NAND_HEADER_SHA256" "$BOOT_NAND_HEADER"
check_sha256 "$MSM5XXX_BOOT_CONTROL_HEADER_SHA256" "$BOOT_CONTROL_HEADER"
check_sha256 "$MSM5XXX_BOOT_LCD_PORTS_HEADER_SHA256" "$BOOT_LCD_PORTS_HEADER"
check_sha256 "$MSM5XXX_TIMER_IRQ_CORE_SHA256" "$TIMER_IRQ_CORE"
check_sha256 "$MSM5XXX_IRQ_CORE_SHA256" "$IRQ_CORE"
check_sha256 "$MSM5XXX_TIMER_IRQ_HEADER_SHA256" "$TIMER_IRQ_HEADER"
check_sha256 "$MSM5XXX_GPIO_IRQ_HEADER_SHA256" "$GPIO_IRQ_HEADER"
check_sha256 "$MSM5XXX_IRQ_HEADER_SHA256" "$IRQ_HEADER"
check_sha256 "$MSM5XXX_UART_CORE_SHA256" "$UART_CORE"
check_sha256 "$MSM5XXX_UIM_CORE_SHA256" "$UIM_CORE"
check_sha256 "$MSM5XXX_UART_HEADER_SHA256" "$UART_HEADER"
check_sha256 "$MSM5XXX_UIM_HEADER_SHA256" "$UIM_HEADER"
check_sha256 "$MSM5XXX_SPI_NV_CORE_SHA256" "$SPI_NV_CORE"
check_sha256 "$MSM5XXX_PMIC_SERIAL_CORE_SHA256" "$PMIC_SERIAL_CORE"
check_sha256 "$MSM5XXX_PMIC_SERIAL_HEADER_SHA256" "$PMIC_SERIAL_HEADER"
check_sha256 "$MSM5XXX_SMALL_NAND_HEADER_SHA256" "$SMALL_NAND_HEADER"
check_sha256 "$MSM5XXX_SPI_NV_HEADER_SHA256" "$SPI_NV_HEADER"
check_sha256 "$MSM5XXX_PROTECTED_NOR_CORE_SHA256" "$PROTECTED_NOR_CORE"
check_sha256 "$MSM5XXX_BOOT_STATUS_NOR_CORE_SHA256" "$BOOT_STATUS_NOR_CORE"
check_sha256 "$MSM5XXX_PROTECTED_NOR_HEADER_SHA256" "$PROTECTED_NOR_HEADER"
check_sha256 "$MSM5XXX_BOOT_STATUS_NOR_HEADER_SHA256" "$BOOT_STATUS_NOR_HEADER"
check_sha256 "$MSM5XXX_MDOCPLUS_CORE_SHA256" "$MDOCPLUS_CORE"
check_sha256 "$MSM5XXX_MDOCPLUS_HEADER_SHA256" "$MDOCPLUS_HEADER"
check_sha256 "$MSM5XXX_COMPANION_LINK_CORE_SHA256" "$COMPANION_LINK_CORE"
check_sha256 "$MSM5XXX_COMPANION_LINK_HEADER_SHA256" "$COMPANION_LINK_HEADER"
check_sha256 "$MSM5XXX_RF_SYNTH_CORE_SHA256" "$RF_SYNTH_CORE"
check_sha256 "$MSM5XXX_RF_SYNTH_HEADER_SHA256" "$RF_SYNTH_HEADER"
check_sha256 "$MSM5XXX_RF_SYNTH_DEVICE_CORE_SHA256" "$RF_SYNTH_DEVICE_CORE"
check_sha256 "$MSM5XXX_RF_SYNTH_DEVICE_HEADER_SHA256" "$RF_SYNTH_DEVICE_HEADER"
check_sha256 "$MSM5XXX_SEARCH2_CORE_SHA256" "$SEARCH2_CORE"
check_sha256 "$MSM5XXX_SEARCH2_HEADER_SHA256" "$SEARCH2_HEADER"
check_sha256 "$MSM5XXX_TONE_CORE_SHA256" "$TONE_CORE"
check_sha256 "$MSM5XXX_TONE_HEADER_SHA256" "$TONE_HEADER"
check_sha256 "$MSM5XXX_TRANSPORT_SHA256" "$TRANSPORT"

mkdir -p "$OUTPUT"
tar -xJf "$ARCHIVE" --strip-components=1 -C "$OUTPUT"
if [ "$(tr -d '\r\n' < "$OUTPUT/VERSION")" != "$QEMU_VERSION" ]; then
    echo "unexpected QEMU source version" >&2
    exit 1
fi
if [ "$(sed -n 's/^revision = //p' "$OUTPUT/subprojects/dtc.wrap")" != "$QEMU_DTC_REVISION" ]; then
    echo "unexpected QEMU DTC revision" >&2
    exit 1
fi
patch -p1 -d "$OUTPUT" < "$PATCH"
patch -p1 -d "$OUTPUT" < "$CFI02_PATCH"
patch -p1 -d "$OUTPUT" < "$CFI01_SHARP_PCR_PATCH"
patch -p1 -d "$OUTPUT" < "$CFI01_W18_PATCH"
patch -p1 -d "$OUTPUT" < "$CFI01_BOOT_PAGE_PATCH"
patch -p1 -d "$OUTPUT" < "$DSOUND_PATCH"
patch -p1 -d "$OUTPUT" < "$ARM_LEGACY_ALIGNMENT_PATCH"
patch -p1 -d "$OUTPUT" < "$ARM_NOR_INSTRUCTIONS_PATCH"
cp "$MACHINE" "$OUTPUT/hw/arm/msm5xxx-poc.c"
# Both monolithic and mechanically split trees use this staging path on every host.
for file in "$ROOT"/msm5xxx-poc-*.c "$ROOT"/msm5xxx-poc-*.h; do
    [ -f "$file" ] || continue
    cp "$file" "$OUTPUT/hw/arm/"
    cmp "$file" "$OUTPUT/hw/arm/$(basename "$file")"
done
cp "$AUDIO_REQUEST_CORE" "$OUTPUT/hw/arm/msm5xxx-audio-request.c"
cp "$MA2_CORE" "$OUTPUT/hw/arm/msm5xxx-ma2-audio.c"
cp "$BOOT_UPLOAD_HEADER" "$OUTPUT/hw/arm/msm5xxx-boot-upload.h"
cmp "$BOOT_UPLOAD_HEADER" "$OUTPUT/hw/arm/msm5xxx-boot-upload.h"
check_sha256 "$MSM5XXX_BOOT_UPLOAD_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-boot-upload.h"
cp "$AUDIO_REQUEST_HEADER" "$OUTPUT/hw/arm/msm5xxx-audio-request.h"
cp "$MA2_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma2-audio.h"
cp "$MA3_CORE" "$OUTPUT/hw/arm/msm5xxx-ma3-audio.c"
cp "$MA3_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma3-audio.h"
cp "$MA3_RENDER_CORE" "$OUTPUT/hw/arm/msm5xxx-ma3-render.c"
cp "$MA3_RENDER_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma3-render.h"
cp "$MA3_STREAM_CORE" "$OUTPUT/hw/arm/msm5xxx-ma3-stream.c"
cp "$MA3_STREAM_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma3-stream.h"
cp "$AUDIO_SYNTH_CORE" "$OUTPUT/hw/arm/msm5xxx-audio-synth.c"
cp "$AUDIO_SYNTH_HEADER" "$OUTPUT/hw/arm/msm5xxx-audio-synth.h"
cp "$MA5_CORE" "$OUTPUT/hw/arm/msm5xxx-ma5-audio.c"
cp "$MA5_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma5-audio.h"
cp "$MA5_GAIN_CORE" "$OUTPUT/hw/arm/msm5xxx-ma5-gain.c"
cp "$MA5_GAIN_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma5-gain.h"
cp "$MA5_WT_CORE" "$OUTPUT/hw/arm/msm5xxx-ma5-wt-engine.c"
cp "$MA5_WT_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma5-wt-engine.h"
cp "$MA5_FM_VOICE_CORE" "$OUTPUT/hw/arm/msm5xxx-ma5-fm-voice.c"
cp "$MA5_FM_VOICE_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma5-fm-voice.h"
cp "$MA5_OPERATOR_CORE" "$OUTPUT/hw/arm/msm5xxx-ma5-operator.c"
cp "$MA5_OPERATOR_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma5-operator.h"
cp "$MA5_WAVEFORM_CORE" "$OUTPUT/hw/arm/msm5xxx-ma5-waveform.c"
cp "$MA5_WAVEFORM_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma5-waveform.h"
cp "$MA5_PCM_QUEUE_CORE" "$OUTPUT/hw/arm/msm5xxx-ma5-pcm-queue.c"
cp "$MA5_PCM_QUEUE_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma5-pcm-queue.h"
cp "$MA5_RATECONV_CORE" "$OUTPUT/hw/arm/msm5xxx-ma5-rateconv.c"
cp "$MA5_RATECONV_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma5-rateconv.h"
cp "$MA5_PCM_OUTPUT_CORE" "$OUTPUT/hw/arm/msm5xxx-ma5-pcm-output.c"
cp "$MA5_PCM_OUTPUT_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma5-pcm-output.h"
cp "$MA_HW_CORE" "$OUTPUT/hw/arm/msm5xxx-ma-hw-bridge.c"
cp "$MA_HW_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma-hw-bridge.h"
cp "$MA_HW_PROTOCOL" "$OUTPUT/hw/arm/msm5xxx-ma-hw-protocol.h"
cp "$MA_HW_TRANSLATE_CORE" "$OUTPUT/hw/arm/msm5xxx-ma-hw-translate.c"
cp "$MA_HW_TRANSLATE_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma-hw-translate.h"
cp "$MA2_HW_TRANSLATE_CORE" "$OUTPUT/hw/arm/msm5xxx-ma2-hw-translate.c"
cp "$MA2_HW_TRANSLATE_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma2-hw-translate.h"
cp "$MA3_HW_TRANSLATE_CORE" "$OUTPUT/hw/arm/msm5xxx-ma3-hw-translate.c"
cp "$MA3_HW_TRANSLATE_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma3-hw-translate.h"
cp "$MA7_NATIVE_CORE" "$OUTPUT/hw/arm/msm5xxx-ma7-native.c"
cp "$MA7_NATIVE_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma7-native.h"
cp "$MA7_HW_TRANSLATE_CORE" "$OUTPUT/hw/arm/msm5xxx-ma7-hw-translate.c"
cp "$MA7_HW_TRANSLATE_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma7-hw-translate.h"
cp "$SMALL_NAND_CORE" "$OUTPUT/hw/arm/msm5xxx-small-page-nand.c"
cp "$BOOT_NAND_CORE" "$OUTPUT/hw/arm/msm5xxx-boot-nand.c"
cp "$BOOT_CONTROL_CORE" "$OUTPUT/hw/arm/msm5xxx-boot-control.c"
cp "$BOOT_NAND_HEADER" "$OUTPUT/hw/arm/msm5xxx-boot-nand.h"
cp "$BOOT_CONTROL_HEADER" "$OUTPUT/hw/arm/msm5xxx-boot-control.h"
cp "$BOOT_LCD_PORTS_HEADER" "$OUTPUT/hw/arm/msm5xxx-boot-lcd-ports.h"
cp "$TIMER_IRQ_CORE" "$OUTPUT/hw/arm/msm5xxx-timer-irq.c"
cp "$IRQ_CORE" "$OUTPUT/hw/arm/msm5xxx-irq.c"
cp "$TIMER_IRQ_HEADER" "$OUTPUT/hw/arm/msm5xxx-timer-irq.h"
cp "$GPIO_IRQ_HEADER" "$OUTPUT/hw/arm/msm5xxx-gpio-irq.h"
cp "$IRQ_HEADER" "$OUTPUT/hw/arm/msm5xxx-irq.h"
cp "$UART_CORE" "$OUTPUT/hw/arm/msm5xxx-uart.c"
cp "$UIM_CORE" "$OUTPUT/hw/arm/msm5xxx-uim.c"
cp "$UART_HEADER" "$OUTPUT/hw/arm/msm5xxx-uart.h"
cp "$UIM_HEADER" "$OUTPUT/hw/arm/msm5xxx-uim.h"
cp "$SPI_NV_CORE" "$OUTPUT/hw/arm/msm5xxx-spi-nv.c"
cp "$PMIC_SERIAL_CORE" "$OUTPUT/hw/arm/msm5xxx-pmic-serial.c"
cp "$PMIC_SERIAL_HEADER" "$OUTPUT/hw/arm/msm5xxx-pmic-serial.h"
cp "$SMALL_NAND_HEADER" "$OUTPUT/hw/arm/msm5xxx-small-page-nand.h"
cp "$SPI_NV_HEADER" "$OUTPUT/hw/arm/msm5xxx-spi-nv.h"
cp "$PROTECTED_NOR_CORE" "$OUTPUT/hw/arm/msm5xxx-protected-nor.c"
cp "$BOOT_STATUS_NOR_CORE" "$OUTPUT/hw/arm/msm5xxx-boot-status-nor.c"
cp "$PROTECTED_NOR_HEADER" "$OUTPUT/hw/arm/msm5xxx-protected-nor.h"
cp "$BOOT_STATUS_NOR_HEADER" "$OUTPUT/hw/arm/msm5xxx-boot-status-nor.h"
cp "$MDOCPLUS_CORE" "$OUTPUT/hw/arm/msm5xxx-mdocplus.c"
cp "$MDOCPLUS_HEADER" "$OUTPUT/hw/arm/msm5xxx-mdocplus.h"
cp "$COMPANION_LINK_CORE" "$OUTPUT/hw/arm/msm5xxx-companion-link.c"
cp "$COMPANION_LINK_HEADER" "$OUTPUT/hw/arm/msm5xxx-companion-link.h"
cp "$RF_SYNTH_DEVICE_HEADER" "$OUTPUT/hw/arm/msm5xxx-rf-synth-device.h"
cp "$RF_SYNTH_DEVICE_CORE" "$OUTPUT/hw/arm/msm5xxx-rf-synth-device.c"
cp "$RF_SYNTH_HEADER" "$OUTPUT/hw/arm/msm5xxx-rf-synth.h"
cp "$RF_SYNTH_CORE" "$OUTPUT/hw/arm/msm5xxx-rf-synth.c"
cp "$SEARCH2_CORE" "$OUTPUT/hw/arm/msm5xxx-search2.c"
cp "$SEARCH2_HEADER" "$OUTPUT/hw/arm/msm5xxx-search2.h"
cp "$TONE_CORE" "$OUTPUT/hw/arm/msm5xxx-tone.c"
cp "$TONE_HEADER" "$OUTPUT/hw/arm/msm5xxx-tone.h"
cp "$DISPLAY_FAST_CORE" "$OUTPUT/hw/arm/msm5xxx-display-fast.c"
cmp "$DISPLAY_FAST_CORE" "$OUTPUT/hw/arm/msm5xxx-display-fast.c"
check_sha256 "$MSM5XXX_DISPLAY_FAST_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-display-fast.c"
cp "$DISPLAY_FAST_HEADER" "$OUTPUT/hw/arm/msm5xxx-display-fast.h"
cmp "$DISPLAY_FAST_HEADER" "$OUTPUT/hw/arm/msm5xxx-display-fast.h"
check_sha256 "$MSM5XXX_DISPLAY_FAST_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-display-fast.h"
cp "$DISPLAY_PACKED2_CORE" "$OUTPUT/hw/arm/msm5xxx-display-packed2.c"
cmp "$DISPLAY_PACKED2_CORE" "$OUTPUT/hw/arm/msm5xxx-display-packed2.c"
check_sha256 "$MSM5XXX_DISPLAY_PACKED2_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-display-packed2.c"
cp "$DISPLAY_PACKED2_HEADER" "$OUTPUT/hw/arm/msm5xxx-display-packed2.h"
cmp "$DISPLAY_PACKED2_HEADER" "$OUTPUT/hw/arm/msm5xxx-display-packed2.h"
check_sha256 "$MSM5XXX_DISPLAY_PACKED2_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-display-packed2.h"
cp "$DISPLAY_BRIDGE_CORE" "$OUTPUT/hw/arm/msm5xxx-display-bridge.c"
cmp "$DISPLAY_BRIDGE_CORE" "$OUTPUT/hw/arm/msm5xxx-display-bridge.c"
check_sha256 "$MSM5XXX_DISPLAY_BRIDGE_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-display-bridge.c"
cp "$DISPLAY_BRIDGE_HEADER" "$OUTPUT/hw/arm/msm5xxx-display-bridge.h"
cmp "$DISPLAY_BRIDGE_HEADER" "$OUTPUT/hw/arm/msm5xxx-display-bridge.h"
check_sha256 "$MSM5XXX_DISPLAY_BRIDGE_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-display-bridge.h"
{
    printf '%s\n' '# Modified by MSM5xxx emulator contributors, 2026-10-02: register the MSM5xxx machine and audio sources.'
    cat "$OUTPUT/hw/arm/meson.build"
} > "$OUTPUT/hw/arm/meson.build.msm5xxx"
mv "$OUTPUT/hw/arm/meson.build.msm5xxx" "$OUTPUT/hw/arm/meson.build"
printf "\narm_common_ss.add(files('msm5xxx-poc.c', 'msm5xxx-ma-hw-bridge.c', 'msm5xxx-ma-hw-translate.c', 'msm5xxx-ma2-hw-translate.c', 'msm5xxx-ma3-hw-translate.c', 'msm5xxx-ma7-native.c', 'msm5xxx-ma7-hw-translate.c', 'msm5xxx-audio-request.c', 'msm5xxx-audio-synth.c', 'msm5xxx-ma2-audio.c', 'msm5xxx-ma3-audio.c', 'msm5xxx-ma3-render.c', 'msm5xxx-ma3-stream.c', 'msm5xxx-ma5-audio.c', 'msm5xxx-ma5-gain.c', 'msm5xxx-ma5-wt-engine.c', 'msm5xxx-ma5-fm-voice.c', 'msm5xxx-ma5-operator.c', 'msm5xxx-ma5-waveform.c', 'msm5xxx-ma5-pcm-queue.c', 'msm5xxx-ma5-rateconv.c', 'msm5xxx-ma5-pcm-output.c', 'msm5xxx-tone.c', 'msm5xxx-search2.c', 'msm5xxx-small-page-nand.c', 'msm5xxx-boot-nand.c', 'msm5xxx-boot-control.c', 'msm5xxx-timer-irq.c', 'msm5xxx-irq.c', 'msm5xxx-uart.c', 'msm5xxx-uim.c', 'msm5xxx-spi-nv.c', 'msm5xxx-pmic-serial.c', 'msm5xxx-protected-nor.c', 'msm5xxx-rf-synth-device.c', 'msm5xxx-rf-synth.c', 'msm5xxx-boot-status-nor.c', 'msm5xxx-mdocplus.c'))\n" >> "$OUTPUT/hw/arm/meson.build"

test "$(grep -Fc "arm_common_ss.add(files('msm5xxx-poc.c', 'msm5xxx-ma-hw-bridge.c', 'msm5xxx-ma-hw-translate.c', 'msm5xxx-ma2-hw-translate.c', 'msm5xxx-ma3-hw-translate.c', 'msm5xxx-ma7-native.c', 'msm5xxx-ma7-hw-translate.c', 'msm5xxx-audio-request.c', 'msm5xxx-audio-synth.c', 'msm5xxx-ma2-audio.c', 'msm5xxx-ma3-audio.c', 'msm5xxx-ma3-render.c', 'msm5xxx-ma3-stream.c', 'msm5xxx-ma5-audio.c', 'msm5xxx-ma5-gain.c', 'msm5xxx-ma5-wt-engine.c', 'msm5xxx-ma5-fm-voice.c', 'msm5xxx-ma5-operator.c', 'msm5xxx-ma5-waveform.c', 'msm5xxx-ma5-pcm-queue.c', 'msm5xxx-ma5-rateconv.c', 'msm5xxx-ma5-pcm-output.c', 'msm5xxx-tone.c', 'msm5xxx-search2.c', 'msm5xxx-small-page-nand.c', 'msm5xxx-boot-nand.c', 'msm5xxx-boot-control.c', 'msm5xxx-timer-irq.c', 'msm5xxx-irq.c', 'msm5xxx-uart.c', 'msm5xxx-uim.c', 'msm5xxx-spi-nv.c', 'msm5xxx-pmic-serial.c', 'msm5xxx-protected-nor.c', 'msm5xxx-rf-synth-device.c', 'msm5xxx-rf-synth.c', 'msm5xxx-boot-status-nor.c', 'msm5xxx-mdocplus.c'))" "$OUTPUT/hw/arm/meson.build")" -eq 1
printf "\narm_common_ss.add(files('msm5xxx-poc.c', 'msm5xxx-ma-hw-bridge.c', 'msm5xxx-ma-hw-translate.c', 'msm5xxx-ma2-hw-translate.c', 'msm5xxx-ma3-hw-translate.c', 'msm5xxx-ma7-native.c', 'msm5xxx-ma7-hw-translate.c', 'msm5xxx-audio-request.c', 'msm5xxx-audio-synth.c', 'msm5xxx-ma2-audio.c', 'msm5xxx-ma3-audio.c', 'msm5xxx-ma3-render.c', 'msm5xxx-ma3-stream.c', 'msm5xxx-ma5-audio.c', 'msm5xxx-ma5-gain.c', 'msm5xxx-ma5-wt-engine.c', 'msm5xxx-ma5-fm-voice.c', 'msm5xxx-ma5-operator.c', 'msm5xxx-ma5-waveform.c', 'msm5xxx-ma5-pcm-queue.c', 'msm5xxx-ma5-rateconv.c', 'msm5xxx-ma5-pcm-output.c', 'msm5xxx-tone.c', 'msm5xxx-search2.c', 'msm5xxx-small-page-nand.c', 'msm5xxx-boot-nand.c', 'msm5xxx-boot-control.c', 'msm5xxx-timer-irq.c', 'msm5xxx-irq.c', 'msm5xxx-uart.c', 'msm5xxx-uim.c', 'msm5xxx-spi-nv.c', 'msm5xxx-pmic-serial.c', 'msm5xxx-protected-nor.c', 'msm5xxx-rf-synth-device.c', 'msm5xxx-rf-synth.c', 'msm5xxx-boot-status-nor.c', 'msm5xxx-companion-link.c'))\n" >> "$OUTPUT/hw/arm/meson.build"

test "$(grep -Fc "arm_common_ss.add(files('msm5xxx-poc.c', 'msm5xxx-ma-hw-bridge.c', 'msm5xxx-ma-hw-translate.c', 'msm5xxx-ma2-hw-translate.c', 'msm5xxx-ma3-hw-translate.c', 'msm5xxx-ma7-native.c', 'msm5xxx-ma7-hw-translate.c', 'msm5xxx-audio-request.c', 'msm5xxx-audio-synth.c', 'msm5xxx-ma2-audio.c', 'msm5xxx-ma3-audio.c', 'msm5xxx-ma3-render.c', 'msm5xxx-ma3-stream.c', 'msm5xxx-ma5-audio.c', 'msm5xxx-ma5-gain.c', 'msm5xxx-ma5-wt-engine.c', 'msm5xxx-ma5-fm-voice.c', 'msm5xxx-ma5-operator.c', 'msm5xxx-ma5-waveform.c', 'msm5xxx-ma5-pcm-queue.c', 'msm5xxx-ma5-rateconv.c', 'msm5xxx-ma5-pcm-output.c', 'msm5xxx-tone.c', 'msm5xxx-search2.c', 'msm5xxx-small-page-nand.c', 'msm5xxx-boot-nand.c', 'msm5xxx-boot-control.c', 'msm5xxx-timer-irq.c', 'msm5xxx-irq.c', 'msm5xxx-uart.c', 'msm5xxx-uim.c', 'msm5xxx-spi-nv.c', 'msm5xxx-pmic-serial.c', 'msm5xxx-protected-nor.c', 'msm5xxx-rf-synth-device.c', 'msm5xxx-rf-synth.c', 'msm5xxx-boot-status-nor.c', 'msm5xxx-companion-link.c'))" "$OUTPUT/hw/arm/meson.build")" -eq 1
for file in "$ROOT"/msm5xxx-poc-*.c; do
    [ -f "$file" ] || continue
    printf "arm_common_ss.add(files('%s'))\n" "$(basename "$file")" >> "$OUTPUT/hw/arm/meson.build"
done
cmp "$MACHINE" "$OUTPUT/hw/arm/msm5xxx-poc.c"
cmp "$AUDIO_REQUEST_CORE" "$OUTPUT/hw/arm/msm5xxx-audio-request.c"
cmp "$MA2_CORE" "$OUTPUT/hw/arm/msm5xxx-ma2-audio.c"
cmp "$AUDIO_REQUEST_HEADER" "$OUTPUT/hw/arm/msm5xxx-audio-request.h"
cmp "$MA2_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma2-audio.h"
cmp "$MA3_CORE" "$OUTPUT/hw/arm/msm5xxx-ma3-audio.c"
cmp "$MA3_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma3-audio.h"
cmp "$MA3_RENDER_CORE" "$OUTPUT/hw/arm/msm5xxx-ma3-render.c"
cmp "$MA3_RENDER_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma3-render.h"
cmp "$MA3_STREAM_CORE" "$OUTPUT/hw/arm/msm5xxx-ma3-stream.c"
cmp "$MA3_STREAM_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma3-stream.h"
cmp "$AUDIO_SYNTH_CORE" "$OUTPUT/hw/arm/msm5xxx-audio-synth.c"
cmp "$AUDIO_SYNTH_HEADER" "$OUTPUT/hw/arm/msm5xxx-audio-synth.h"
cmp "$MA5_CORE" "$OUTPUT/hw/arm/msm5xxx-ma5-audio.c"
cmp "$MA5_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma5-audio.h"
cmp "$MA5_GAIN_CORE" "$OUTPUT/hw/arm/msm5xxx-ma5-gain.c"
cmp "$MA5_GAIN_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma5-gain.h"
cmp "$MA5_WT_CORE" "$OUTPUT/hw/arm/msm5xxx-ma5-wt-engine.c"
cmp "$MA5_WT_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma5-wt-engine.h"
cmp "$MA5_FM_VOICE_CORE" "$OUTPUT/hw/arm/msm5xxx-ma5-fm-voice.c"
cmp "$MA5_FM_VOICE_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma5-fm-voice.h"
cmp "$MA5_OPERATOR_CORE" "$OUTPUT/hw/arm/msm5xxx-ma5-operator.c"
cmp "$MA5_OPERATOR_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma5-operator.h"
cmp "$MA5_WAVEFORM_CORE" "$OUTPUT/hw/arm/msm5xxx-ma5-waveform.c"
cmp "$MA5_WAVEFORM_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma5-waveform.h"
cmp "$MA5_PCM_QUEUE_CORE" "$OUTPUT/hw/arm/msm5xxx-ma5-pcm-queue.c"
cmp "$MA5_PCM_QUEUE_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma5-pcm-queue.h"
cmp "$MA5_RATECONV_CORE" "$OUTPUT/hw/arm/msm5xxx-ma5-rateconv.c"
cmp "$MA5_RATECONV_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma5-rateconv.h"
cmp "$MA5_PCM_OUTPUT_CORE" "$OUTPUT/hw/arm/msm5xxx-ma5-pcm-output.c"
cmp "$MA5_PCM_OUTPUT_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma5-pcm-output.h"
cmp "$MA_HW_CORE" "$OUTPUT/hw/arm/msm5xxx-ma-hw-bridge.c"
cmp "$MA_HW_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma-hw-bridge.h"
cmp "$MA_HW_PROTOCOL" "$OUTPUT/hw/arm/msm5xxx-ma-hw-protocol.h"
cmp "$MA_HW_TRANSLATE_CORE" "$OUTPUT/hw/arm/msm5xxx-ma-hw-translate.c"
cmp "$MA_HW_TRANSLATE_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma-hw-translate.h"
cmp "$MA2_HW_TRANSLATE_CORE" "$OUTPUT/hw/arm/msm5xxx-ma2-hw-translate.c"
cmp "$MA2_HW_TRANSLATE_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma2-hw-translate.h"
cmp "$MA3_HW_TRANSLATE_CORE" "$OUTPUT/hw/arm/msm5xxx-ma3-hw-translate.c"
cmp "$MA3_HW_TRANSLATE_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma3-hw-translate.h"
cmp "$MA7_NATIVE_CORE" "$OUTPUT/hw/arm/msm5xxx-ma7-native.c"
cmp "$MA7_NATIVE_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma7-native.h"
cmp "$MA7_HW_TRANSLATE_CORE" "$OUTPUT/hw/arm/msm5xxx-ma7-hw-translate.c"
cmp "$MA7_HW_TRANSLATE_HEADER" "$OUTPUT/hw/arm/msm5xxx-ma7-hw-translate.h"
cmp "$SMALL_NAND_CORE" "$OUTPUT/hw/arm/msm5xxx-small-page-nand.c"
cmp "$BOOT_NAND_CORE" "$OUTPUT/hw/arm/msm5xxx-boot-nand.c"
cmp "$BOOT_CONTROL_CORE" "$OUTPUT/hw/arm/msm5xxx-boot-control.c"
cmp "$BOOT_NAND_HEADER" "$OUTPUT/hw/arm/msm5xxx-boot-nand.h"
cmp "$BOOT_CONTROL_HEADER" "$OUTPUT/hw/arm/msm5xxx-boot-control.h"
cmp "$BOOT_LCD_PORTS_HEADER" "$OUTPUT/hw/arm/msm5xxx-boot-lcd-ports.h"
cmp "$TIMER_IRQ_CORE" "$OUTPUT/hw/arm/msm5xxx-timer-irq.c"
cmp "$IRQ_CORE" "$OUTPUT/hw/arm/msm5xxx-irq.c"
cmp "$TIMER_IRQ_HEADER" "$OUTPUT/hw/arm/msm5xxx-timer-irq.h"
cmp "$GPIO_IRQ_HEADER" "$OUTPUT/hw/arm/msm5xxx-gpio-irq.h"
cmp "$IRQ_HEADER" "$OUTPUT/hw/arm/msm5xxx-irq.h"
cmp "$UART_CORE" "$OUTPUT/hw/arm/msm5xxx-uart.c"
cmp "$UIM_CORE" "$OUTPUT/hw/arm/msm5xxx-uim.c"
cmp "$UART_HEADER" "$OUTPUT/hw/arm/msm5xxx-uart.h"
cmp "$UIM_HEADER" "$OUTPUT/hw/arm/msm5xxx-uim.h"
cmp "$SPI_NV_CORE" "$OUTPUT/hw/arm/msm5xxx-spi-nv.c"
cmp "$PMIC_SERIAL_CORE" "$OUTPUT/hw/arm/msm5xxx-pmic-serial.c"
cmp "$PMIC_SERIAL_HEADER" "$OUTPUT/hw/arm/msm5xxx-pmic-serial.h"
cmp "$SMALL_NAND_HEADER" "$OUTPUT/hw/arm/msm5xxx-small-page-nand.h"
cmp "$SPI_NV_HEADER" "$OUTPUT/hw/arm/msm5xxx-spi-nv.h"
cmp "$PROTECTED_NOR_CORE" "$OUTPUT/hw/arm/msm5xxx-protected-nor.c"
cmp "$BOOT_STATUS_NOR_CORE" "$OUTPUT/hw/arm/msm5xxx-boot-status-nor.c"
cmp "$PROTECTED_NOR_HEADER" "$OUTPUT/hw/arm/msm5xxx-protected-nor.h"
cmp "$BOOT_STATUS_NOR_HEADER" "$OUTPUT/hw/arm/msm5xxx-boot-status-nor.h"
cmp "$MDOCPLUS_CORE" "$OUTPUT/hw/arm/msm5xxx-mdocplus.c"
cmp "$MDOCPLUS_HEADER" "$OUTPUT/hw/arm/msm5xxx-mdocplus.h"
cmp "$COMPANION_LINK_CORE" "$OUTPUT/hw/arm/msm5xxx-companion-link.c"
cmp "$COMPANION_LINK_HEADER" "$OUTPUT/hw/arm/msm5xxx-companion-link.h"
cmp "$RF_SYNTH_DEVICE_HEADER" "$OUTPUT/hw/arm/msm5xxx-rf-synth-device.h"
cmp "$RF_SYNTH_DEVICE_CORE" "$OUTPUT/hw/arm/msm5xxx-rf-synth-device.c"
cmp "$RF_SYNTH_HEADER" "$OUTPUT/hw/arm/msm5xxx-rf-synth.h"
cmp "$RF_SYNTH_CORE" "$OUTPUT/hw/arm/msm5xxx-rf-synth.c"
cmp "$SEARCH2_CORE" "$OUTPUT/hw/arm/msm5xxx-search2.c"
cmp "$SEARCH2_HEADER" "$OUTPUT/hw/arm/msm5xxx-search2.h"
cmp "$TONE_CORE" "$OUTPUT/hw/arm/msm5xxx-tone.c"
cmp "$TONE_HEADER" "$OUTPUT/hw/arm/msm5xxx-tone.h"
check_sha256 "$MSM5XXX_MACHINE_SHA256" "$OUTPUT/hw/arm/msm5xxx-poc.c"
check_sha256 "$MSM5XXX_AUDIO_REQUEST_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-audio-request.c"
check_sha256 "$MSM5XXX_MA2_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma2-audio.c"
check_sha256 "$MSM5XXX_AUDIO_REQUEST_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-audio-request.h"
check_sha256 "$MSM5XXX_MA2_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma2-audio.h"
check_sha256 "$MSM5XXX_MA3_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma3-audio.c"
check_sha256 "$MSM5XXX_MA3_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma3-audio.h"
check_sha256 "$MSM5XXX_MA3_RENDER_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma3-render.c"
check_sha256 "$MSM5XXX_MA3_RENDER_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma3-render.h"
check_sha256 "$MSM5XXX_MA3_STREAM_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma3-stream.c"
check_sha256 "$MSM5XXX_MA3_STREAM_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma3-stream.h"
check_sha256 "$MSM5XXX_AUDIO_SYNTH_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-audio-synth.c"
check_sha256 "$MSM5XXX_AUDIO_SYNTH_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-audio-synth.h"
check_sha256 "$MSM5XXX_MA5_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma5-audio.c"
check_sha256 "$MSM5XXX_MA5_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma5-audio.h"
check_sha256 "$MSM5XXX_MA5_GAIN_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma5-gain.c"
check_sha256 "$MSM5XXX_MA5_GAIN_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma5-gain.h"
check_sha256 "$MSM5XXX_MA5_WT_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma5-wt-engine.c"
check_sha256 "$MSM5XXX_MA5_WT_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma5-wt-engine.h"
check_sha256 "$MSM5XXX_MA5_FM_VOICE_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma5-fm-voice.c"
check_sha256 "$MSM5XXX_MA5_FM_VOICE_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma5-fm-voice.h"
check_sha256 "$MSM5XXX_MA5_OPERATOR_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma5-operator.c"
check_sha256 "$MSM5XXX_MA5_OPERATOR_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma5-operator.h"
check_sha256 "$MSM5XXX_MA5_WAVEFORM_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma5-waveform.c"
check_sha256 "$MSM5XXX_MA5_WAVEFORM_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma5-waveform.h"
check_sha256 "$MSM5XXX_MA5_PCM_QUEUE_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma5-pcm-queue.c"
check_sha256 "$MSM5XXX_MA5_PCM_QUEUE_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma5-pcm-queue.h"
check_sha256 "$MSM5XXX_MA5_RATECONV_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma5-rateconv.c"
check_sha256 "$MSM5XXX_MA5_RATECONV_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma5-rateconv.h"
check_sha256 "$MSM5XXX_MA5_PCM_OUTPUT_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma5-pcm-output.c"
check_sha256 "$MSM5XXX_MA5_PCM_OUTPUT_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma5-pcm-output.h"
check_sha256 "$MSM5XXX_MA_HW_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma-hw-bridge.c"
check_sha256 "$MSM5XXX_MA_HW_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma-hw-bridge.h"
check_sha256 "$MSM5XXX_MA_HW_PROTOCOL_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma-hw-protocol.h"
check_sha256 "$MSM5XXX_MA_HW_TRANSLATE_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma-hw-translate.c"
check_sha256 "$MSM5XXX_MA_HW_TRANSLATE_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma-hw-translate.h"
check_sha256 "$MSM5XXX_MA2_HW_TRANSLATE_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma2-hw-translate.c"
check_sha256 "$MSM5XXX_MA2_HW_TRANSLATE_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma2-hw-translate.h"
check_sha256 "$MSM5XXX_MA3_HW_TRANSLATE_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma3-hw-translate.c"
check_sha256 "$MSM5XXX_MA3_HW_TRANSLATE_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma3-hw-translate.h"
check_sha256 "$MSM5XXX_MA7_NATIVE_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma7-native.c"
check_sha256 "$MSM5XXX_MA7_NATIVE_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma7-native.h"
check_sha256 "$MSM5XXX_MA7_HW_TRANSLATE_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma7-hw-translate.c"
check_sha256 "$MSM5XXX_MA7_HW_TRANSLATE_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-ma7-hw-translate.h"
check_sha256 "$MSM5XXX_SMALL_NAND_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-small-page-nand.c"
check_sha256 "$MSM5XXX_BOOT_NAND_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-boot-nand.c"
check_sha256 "$MSM5XXX_BOOT_CONTROL_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-boot-control.c"
check_sha256 "$MSM5XXX_BOOT_NAND_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-boot-nand.h"
check_sha256 "$MSM5XXX_BOOT_CONTROL_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-boot-control.h"
check_sha256 "$MSM5XXX_BOOT_LCD_PORTS_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-boot-lcd-ports.h"
check_sha256 "$MSM5XXX_TIMER_IRQ_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-timer-irq.c"
check_sha256 "$MSM5XXX_IRQ_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-irq.c"
check_sha256 "$MSM5XXX_TIMER_IRQ_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-timer-irq.h"
check_sha256 "$MSM5XXX_GPIO_IRQ_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-gpio-irq.h"
check_sha256 "$MSM5XXX_IRQ_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-irq.h"
check_sha256 "$MSM5XXX_UART_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-uart.c"
check_sha256 "$MSM5XXX_UIM_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-uim.c"
check_sha256 "$MSM5XXX_UART_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-uart.h"
check_sha256 "$MSM5XXX_UIM_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-uim.h"
check_sha256 "$MSM5XXX_SPI_NV_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-spi-nv.c"
check_sha256 "$MSM5XXX_PMIC_SERIAL_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-pmic-serial.c"
check_sha256 "$MSM5XXX_PMIC_SERIAL_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-pmic-serial.h"
check_sha256 "$MSM5XXX_SMALL_NAND_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-small-page-nand.h"
check_sha256 "$MSM5XXX_SPI_NV_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-spi-nv.h"
check_sha256 "$MSM5XXX_PROTECTED_NOR_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-protected-nor.c"
check_sha256 "$MSM5XXX_BOOT_STATUS_NOR_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-boot-status-nor.c"
check_sha256 "$MSM5XXX_PROTECTED_NOR_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-protected-nor.h"
check_sha256 "$MSM5XXX_BOOT_STATUS_NOR_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-boot-status-nor.h"
check_sha256 "$MSM5XXX_MDOCPLUS_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-mdocplus.c"
check_sha256 "$MSM5XXX_MDOCPLUS_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-mdocplus.h"
check_sha256 "$MSM5XXX_COMPANION_LINK_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-companion-link.c"
check_sha256 "$MSM5XXX_COMPANION_LINK_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-companion-link.h"
check_sha256 "$MSM5XXX_RF_SYNTH_DEVICE_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-rf-synth-device.h"
check_sha256 "$MSM5XXX_RF_SYNTH_DEVICE_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-rf-synth-device.c"
check_sha256 "$MSM5XXX_RF_SYNTH_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-rf-synth.h"
check_sha256 "$MSM5XXX_RF_SYNTH_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-rf-synth.c"
check_sha256 "$MSM5XXX_SEARCH2_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-search2.c"
check_sha256 "$MSM5XXX_SEARCH2_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-search2.h"
check_sha256 "$MSM5XXX_TONE_CORE_SHA256" "$OUTPUT/hw/arm/msm5xxx-tone.c"
check_sha256 "$MSM5XXX_TONE_HEADER_SHA256" "$OUTPUT/hw/arm/msm5xxx-tone.h"

printf "%s\n" "arm_common_ss.add(files('msm5xxx-display-fast.c', 'msm5xxx-display-packed2.c', 'msm5xxx-display-bridge.c'))" >> "$OUTPUT/hw/arm/meson.build"

cat > "$OUTPUT/MSM5XXX_STAGING_INFO" <<EOF
QEMU_VERSION=$QEMU_VERSION
QEMU_ARCHIVE_SHA256=$QEMU_ARCHIVE_SHA256
QEMU_DTC_URL=$QEMU_DTC_URL
QEMU_DTC_REVISION=$QEMU_DTC_REVISION
MSM5XXX_CPU_CLOCK_STOP_PATCH_SHA256=$MSM5XXX_CPU_CLOCK_STOP_PATCH_SHA256
MSM5XXX_CFI02_PATCH_SHA256=$MSM5XXX_CFI02_PATCH_SHA256
MSM5XXX_CFI01_SHARP_PCR_PATCH_SHA256=$MSM5XXX_CFI01_SHARP_PCR_PATCH_SHA256
MSM5XXX_CFI01_W18_PATCH_SHA256=$MSM5XXX_CFI01_W18_PATCH_SHA256
MSM5XXX_CFI01_BOOT_PAGE_PATCH_SHA256=$MSM5XXX_CFI01_BOOT_PAGE_PATCH_SHA256
MSM5XXX_DSOUND_PATCH_SHA256=$MSM5XXX_DSOUND_PATCH_SHA256
MSM5XXX_ARM_LEGACY_ALIGNMENT_PATCH_SHA256=$MSM5XXX_ARM_LEGACY_ALIGNMENT_PATCH_SHA256
MSM5XXX_ARM_NOR_INSTRUCTIONS_PATCH_SHA256=$MSM5XXX_ARM_NOR_INSTRUCTIONS_PATCH_SHA256
MSM5XXX_ANDROID_PATCH_SHA256=$MSM5XXX_ANDROID_PATCH_SHA256
MSM5XXX_MACHINE_SHA256=$MSM5XXX_MACHINE_SHA256
MSM5XXX_BOOT_UPLOAD_HEADER_SHA256=$MSM5XXX_BOOT_UPLOAD_HEADER_SHA256
MSM5XXX_AUDIO_REQUEST_CORE_SHA256=$MSM5XXX_AUDIO_REQUEST_CORE_SHA256
MSM5XXX_MA2_CORE_SHA256=$MSM5XXX_MA2_CORE_SHA256
MSM5XXX_AUDIO_REQUEST_HEADER_SHA256=$MSM5XXX_AUDIO_REQUEST_HEADER_SHA256
MSM5XXX_MA2_HEADER_SHA256=$MSM5XXX_MA2_HEADER_SHA256
MSM5XXX_MA3_CORE_SHA256=$MSM5XXX_MA3_CORE_SHA256
MSM5XXX_MA3_HEADER_SHA256=$MSM5XXX_MA3_HEADER_SHA256
MSM5XXX_MA3_RENDER_CORE_SHA256=$MSM5XXX_MA3_RENDER_CORE_SHA256
MSM5XXX_MA3_RENDER_HEADER_SHA256=$MSM5XXX_MA3_RENDER_HEADER_SHA256
MSM5XXX_MA3_STREAM_CORE_SHA256=$MSM5XXX_MA3_STREAM_CORE_SHA256
MSM5XXX_MA3_STREAM_HEADER_SHA256=$MSM5XXX_MA3_STREAM_HEADER_SHA256
MSM5XXX_AUDIO_SYNTH_CORE_SHA256=$MSM5XXX_AUDIO_SYNTH_CORE_SHA256
MSM5XXX_AUDIO_SYNTH_HEADER_SHA256=$MSM5XXX_AUDIO_SYNTH_HEADER_SHA256
MSM5XXX_MA5_CORE_SHA256=$MSM5XXX_MA5_CORE_SHA256
MSM5XXX_MA5_HEADER_SHA256=$MSM5XXX_MA5_HEADER_SHA256
MSM5XXX_MA5_GAIN_CORE_SHA256=$MSM5XXX_MA5_GAIN_CORE_SHA256
MSM5XXX_MA5_GAIN_HEADER_SHA256=$MSM5XXX_MA5_GAIN_HEADER_SHA256
MSM5XXX_MA5_WT_CORE_SHA256=$MSM5XXX_MA5_WT_CORE_SHA256
MSM5XXX_MA5_WT_HEADER_SHA256=$MSM5XXX_MA5_WT_HEADER_SHA256
MSM5XXX_MA5_FM_VOICE_CORE_SHA256=$MSM5XXX_MA5_FM_VOICE_CORE_SHA256
MSM5XXX_MA5_FM_VOICE_HEADER_SHA256=$MSM5XXX_MA5_FM_VOICE_HEADER_SHA256
MSM5XXX_MA5_OPERATOR_CORE_SHA256=$MSM5XXX_MA5_OPERATOR_CORE_SHA256
MSM5XXX_MA5_OPERATOR_HEADER_SHA256=$MSM5XXX_MA5_OPERATOR_HEADER_SHA256
MSM5XXX_MA5_WAVEFORM_CORE_SHA256=$MSM5XXX_MA5_WAVEFORM_CORE_SHA256
MSM5XXX_MA5_WAVEFORM_HEADER_SHA256=$MSM5XXX_MA5_WAVEFORM_HEADER_SHA256
MSM5XXX_MA5_PCM_QUEUE_CORE_SHA256=$MSM5XXX_MA5_PCM_QUEUE_CORE_SHA256
MSM5XXX_MA5_PCM_QUEUE_HEADER_SHA256=$MSM5XXX_MA5_PCM_QUEUE_HEADER_SHA256
MSM5XXX_MA5_RATECONV_CORE_SHA256=$MSM5XXX_MA5_RATECONV_CORE_SHA256
MSM5XXX_MA5_RATECONV_HEADER_SHA256=$MSM5XXX_MA5_RATECONV_HEADER_SHA256
MSM5XXX_MA5_PCM_OUTPUT_CORE_SHA256=$MSM5XXX_MA5_PCM_OUTPUT_CORE_SHA256
MSM5XXX_MA5_PCM_OUTPUT_HEADER_SHA256=$MSM5XXX_MA5_PCM_OUTPUT_HEADER_SHA256
MSM5XXX_MA_HW_CORE_SHA256=$MSM5XXX_MA_HW_CORE_SHA256
MSM5XXX_MA_HW_HEADER_SHA256=$MSM5XXX_MA_HW_HEADER_SHA256
MSM5XXX_MA_HW_PROTOCOL_SHA256=$MSM5XXX_MA_HW_PROTOCOL_SHA256
MSM5XXX_MA_HW_TRANSLATE_CORE_SHA256=$MSM5XXX_MA_HW_TRANSLATE_CORE_SHA256
MSM5XXX_MA_HW_TRANSLATE_HEADER_SHA256=$MSM5XXX_MA_HW_TRANSLATE_HEADER_SHA256
MSM5XXX_MA2_HW_TRANSLATE_CORE_SHA256=$MSM5XXX_MA2_HW_TRANSLATE_CORE_SHA256
MSM5XXX_MA2_HW_TRANSLATE_HEADER_SHA256=$MSM5XXX_MA2_HW_TRANSLATE_HEADER_SHA256
MSM5XXX_MA3_HW_TRANSLATE_CORE_SHA256=$MSM5XXX_MA3_HW_TRANSLATE_CORE_SHA256
MSM5XXX_MA3_HW_TRANSLATE_HEADER_SHA256=$MSM5XXX_MA3_HW_TRANSLATE_HEADER_SHA256
MSM5XXX_MA7_NATIVE_CORE_SHA256=$MSM5XXX_MA7_NATIVE_CORE_SHA256
MSM5XXX_MA7_NATIVE_HEADER_SHA256=$MSM5XXX_MA7_NATIVE_HEADER_SHA256
MSM5XXX_MA7_HW_TRANSLATE_CORE_SHA256=$MSM5XXX_MA7_HW_TRANSLATE_CORE_SHA256
MSM5XXX_MA7_HW_TRANSLATE_HEADER_SHA256=$MSM5XXX_MA7_HW_TRANSLATE_HEADER_SHA256
MSM5XXX_SMALL_NAND_CORE_SHA256=$MSM5XXX_SMALL_NAND_CORE_SHA256
MSM5XXX_BOOT_NAND_CORE_SHA256=$MSM5XXX_BOOT_NAND_CORE_SHA256
MSM5XXX_BOOT_CONTROL_CORE_SHA256=$MSM5XXX_BOOT_CONTROL_CORE_SHA256
MSM5XXX_BOOT_NAND_HEADER_SHA256=$MSM5XXX_BOOT_NAND_HEADER_SHA256
MSM5XXX_BOOT_CONTROL_HEADER_SHA256=$MSM5XXX_BOOT_CONTROL_HEADER_SHA256
MSM5XXX_BOOT_LCD_PORTS_HEADER_SHA256=$MSM5XXX_BOOT_LCD_PORTS_HEADER_SHA256
MSM5XXX_TIMER_IRQ_CORE_SHA256=$MSM5XXX_TIMER_IRQ_CORE_SHA256
MSM5XXX_IRQ_CORE_SHA256=$MSM5XXX_IRQ_CORE_SHA256
MSM5XXX_TIMER_IRQ_HEADER_SHA256=$MSM5XXX_TIMER_IRQ_HEADER_SHA256
MSM5XXX_GPIO_IRQ_HEADER_SHA256=$MSM5XXX_GPIO_IRQ_HEADER_SHA256
MSM5XXX_IRQ_HEADER_SHA256=$MSM5XXX_IRQ_HEADER_SHA256
MSM5XXX_UART_CORE_SHA256=$MSM5XXX_UART_CORE_SHA256
MSM5XXX_UIM_CORE_SHA256=$MSM5XXX_UIM_CORE_SHA256
MSM5XXX_UART_HEADER_SHA256=$MSM5XXX_UART_HEADER_SHA256
MSM5XXX_UIM_HEADER_SHA256=$MSM5XXX_UIM_HEADER_SHA256
MSM5XXX_SPI_NV_CORE_SHA256=$MSM5XXX_SPI_NV_CORE_SHA256
MSM5XXX_PMIC_SERIAL_CORE_SHA256=$MSM5XXX_PMIC_SERIAL_CORE_SHA256
MSM5XXX_PMIC_SERIAL_HEADER_SHA256=$MSM5XXX_PMIC_SERIAL_HEADER_SHA256
MSM5XXX_SMALL_NAND_HEADER_SHA256=$MSM5XXX_SMALL_NAND_HEADER_SHA256
MSM5XXX_SPI_NV_HEADER_SHA256=$MSM5XXX_SPI_NV_HEADER_SHA256
MSM5XXX_PROTECTED_NOR_CORE_SHA256=$MSM5XXX_PROTECTED_NOR_CORE_SHA256
MSM5XXX_BOOT_STATUS_NOR_CORE_SHA256=$MSM5XXX_BOOT_STATUS_NOR_CORE_SHA256
MSM5XXX_PROTECTED_NOR_HEADER_SHA256=$MSM5XXX_PROTECTED_NOR_HEADER_SHA256
MSM5XXX_BOOT_STATUS_NOR_HEADER_SHA256=$MSM5XXX_BOOT_STATUS_NOR_HEADER_SHA256
MSM5XXX_MDOCPLUS_CORE_SHA256=$MSM5XXX_MDOCPLUS_CORE_SHA256
MSM5XXX_MDOCPLUS_HEADER_SHA256=$MSM5XXX_MDOCPLUS_HEADER_SHA256
MSM5XXX_COMPANION_LINK_CORE_SHA256=$MSM5XXX_COMPANION_LINK_CORE_SHA256
MSM5XXX_COMPANION_LINK_HEADER_SHA256=$MSM5XXX_COMPANION_LINK_HEADER_SHA256
MSM5XXX_RF_SYNTH_CORE_SHA256=$MSM5XXX_RF_SYNTH_CORE_SHA256
MSM5XXX_RF_SYNTH_HEADER_SHA256=$MSM5XXX_RF_SYNTH_HEADER_SHA256
MSM5XXX_RF_SYNTH_DEVICE_CORE_SHA256=$MSM5XXX_RF_SYNTH_DEVICE_CORE_SHA256
MSM5XXX_RF_SYNTH_DEVICE_HEADER_SHA256=$MSM5XXX_RF_SYNTH_DEVICE_HEADER_SHA256
MSM5XXX_SEARCH2_CORE_SHA256=$MSM5XXX_SEARCH2_CORE_SHA256
MSM5XXX_SEARCH2_HEADER_SHA256=$MSM5XXX_SEARCH2_HEADER_SHA256
MSM5XXX_DISPLAY_FAST_CORE_SHA256=$MSM5XXX_DISPLAY_FAST_CORE_SHA256
MSM5XXX_DISPLAY_FAST_HEADER_SHA256=$MSM5XXX_DISPLAY_FAST_HEADER_SHA256
MSM5XXX_DISPLAY_PACKED2_CORE_SHA256=$MSM5XXX_DISPLAY_PACKED2_CORE_SHA256
MSM5XXX_DISPLAY_PACKED2_HEADER_SHA256=$MSM5XXX_DISPLAY_PACKED2_HEADER_SHA256
MSM5XXX_DISPLAY_BRIDGE_CORE_SHA256=$MSM5XXX_DISPLAY_BRIDGE_CORE_SHA256
MSM5XXX_DISPLAY_BRIDGE_HEADER_SHA256=$MSM5XXX_DISPLAY_BRIDGE_HEADER_SHA256
MSM5XXX_TRANSPORT_SHA256=$MSM5XXX_TRANSPORT_SHA256
EOF

# Hash every split source/header as well as the machine entry point.
for file in "$ROOT"/msm5xxx-poc-*.c "$ROOT"/msm5xxx-poc-*.h; do
    [ -f "$file" ] || continue
    digest=$(sha256 "$file")
    check_sha256 "$digest" "$OUTPUT/hw/arm/$(basename "$file")"
    printf 'MSM5XXX_SPLIT_SHA256_%s=%s\n' "$(basename "$file" | tr '.-' '__')" "$digest" >> "$OUTPUT/MSM5XXX_STAGING_INFO"
done
