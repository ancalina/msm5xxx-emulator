#ifndef MSM5XXX_POC_INTERNAL_H
#define MSM5XXX_POC_INTERNAL_H
/* split-source: 61682c1654b2345b */
/*
 * Minimal MSM5xxx CPU/MMIO boundary probe.
 *
 * This is an experimental QEMU machine used to measure whether TCG can
 * preserve ARMv4T privileged state while servicing detector-admitted native
 * MSM5xxx device classes. Unclassified behavior retains native backing.
 * Modified 2026-10-01: admit the optional SBI ADC setup transaction.
 * Modified 2026-10-02: add opt-in provisional audio request readback.
 * Modified 2026-10-04: add opt-in bounded command-2 packet consumption.
 * Modified 2026-10-16: add a default-off, one-packet native search transport probe.
 * Modified 2026-10-17: consume bounded encoder FIFO packets without changing backing.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"

/* split-source-end: 61682c1654b2345b */
/* split-source: 8e6aa72b94e80815 */
#include "msm5xxx-boot-upload.h"

/* split-source-end: 8e6aa72b94e80815 */
/* split-source: e4f8101fb253e6c6 */
#include "msm5xxx-poc-gpio-raster.h"

/* split-source-end: e4f8101fb253e6c6 */
/* split-source: 3c762fa6241403b0 */
#include <math.h>

/* split-source-end: 3c762fa6241403b0 */
/* split-source: b849893d0e224096 */
#include "qapi/error.h"

/* split-source-end: b849893d0e224096 */
/* split-source: da8cb9deb6c54dbe */
#include "qapi/visitor.h"

/* split-source-end: da8cb9deb6c54dbe */
/* split-source: 0b2185f2a72f7ed8 */
#include "qemu/cutils.h"

/* split-source-end: 0b2185f2a72f7ed8 */
/* split-source: 44e3a3a444537a7a */
#include "qemu/error-report.h"

/* split-source-end: 44e3a3a444537a7a */
/* split-source: 03199748eac9f09c */
#include "qemu/log.h"

/* split-source-end: 03199748eac9f09c */
/* split-source: 18f7457cffad24fb */
#include "qemu/module.h"

/* split-source-end: 18f7457cffad24fb */
/* split-source: 2220eb5d678de9b1 */
#include "qemu/audio.h"

/* split-source-end: 2220eb5d678de9b1 */
/* split-source: a37752ef7b49a8ea */
#include "qemu/thread.h"

/* split-source-end: a37752ef7b49a8ea */
/* split-source: 9b9ecd4478566ea7 */
#include "qemu/timer.h"

/* split-source-end: 9b9ecd4478566ea7 */
/* split-source: 1e5faedb144f3458 */
#include "qemu/units.h"

/* split-source-end: 1e5faedb144f3458 */
/* split-source: 7bc9b8227bac08cf */
#include "chardev/char.h"

/* split-source-end: 7bc9b8227bac08cf */
/* split-source: b11ff60a95b3a9bd */
#include "chardev/char-fe.h"

/* split-source-end: b11ff60a95b3a9bd */
/* split-source: 884faa97d6d07345 */
#include "exec/cpu-common.h"

/* split-source-end: 884faa97d6d07345 */
/* split-source: 4bf6e151d2df9d0d */
#include "exec/target_page.h"

/* split-source-end: 4bf6e151d2df9d0d */
/* split-source: 91417c461ba82550 */
#include "exec/translation-block.h"

/* split-source-end: 91417c461ba82550 */
/* split-source: a5cc8ce8d534b723 */
#include "tcg/insn-start-words.h"

/* split-source-end: a5cc8ce8d534b723 */
/* split-source: 5f32b55470ea5dd0 */
#include "exec/icount.h"

/* split-source-end: 5f32b55470ea5dd0 */
/* split-source: c2655cbf98cc5cd6 */
#include "hw/arm/machines-qom.h"

/* split-source-end: c2655cbf98cc5cd6 */
/* split-source: 277e0497cc893e4f */
#include "hw/block/flash.h"

/* split-source-end: 277e0497cc893e4f */
/* split-source: cc0bad7eb18c7c52 */
#include "hw/boards.h"

/* split-source-end: cc0bad7eb18c7c52 */
/* split-source: 7e0b1e8a8cd448a8 */
#include "hw/irq.h"

/* split-source-end: 7e0b1e8a8cd448a8 */
/* split-source: 9996a30ac6109d4f */
#include "hw/i2c/bitbang_i2c.h"

/* split-source-end: 9996a30ac6109d4f */
/* split-source: 06b53de0c8ccde2e */
#include "hw/i2c/i2c.h"

/* split-source-end: 06b53de0c8ccde2e */
/* split-source: d7eed0b92dbc20fc */
#include "hw/qdev-properties.h"

/* split-source-end: d7eed0b92dbc20fc */
/* split-source: c19004507dbcf528 */
#include "hw/qdev-properties-system.h"

/* split-source-end: c19004507dbcf528 */
/* split-source: 212048033d9837bd */
#include "hw/sysbus.h"

/* split-source-end: 212048033d9837bd */
/* split-source: d26ab55e6ac51463 */
#include "system/block-backend.h"

/* split-source-end: d26ab55e6ac51463 */
/* split-source: 4f5d3fd6017cb473 */
#include "system/address-spaces.h"

/* split-source-end: 4f5d3fd6017cb473 */
/* split-source: 7c8b0e3d7d913ce8 */
#include "system/cpus.h"

/* split-source-end: 7c8b0e3d7d913ce8 */
/* split-source: 9593d8c2842fe9c3 */
#include "system/reset.h"

/* split-source-end: 9593d8c2842fe9c3 */
/* split-source: 9e6470c8a3e8d4a1 */
#include "system/runstate.h"

/* split-source-end: 9e6470c8a3e8d4a1 */
/* split-source: a81eaee7b71df0e2 */
#include "system/qtest.h"

/* split-source-end: a81eaee7b71df0e2 */
/* split-source: 96272847759cea83 */
#include "target/arm/cpu.h"

/* split-source-end: 96272847759cea83 */
/* split-source: 740acea813953ac7 */
#include "target/arm/cpu-qom.h"

/* split-source-end: 740acea813953ac7 */
/* split-source: 4f48dba77ebee5c0 */
#include "msm5xxx-search2.h"

/* split-source-end: 4f48dba77ebee5c0 */
/* split-source: 069d8279c7e193b1 */
#include "msm5xxx-ma5-audio.h"

/* split-source-end: 069d8279c7e193b1 */
/* split-source: 5a229a8ee147a5a2 */
#include "msm5xxx-small-page-nand.h"

/* split-source-end: 5a229a8ee147a5a2 */
/* split-source: 5c974cc8819020a1 */
#include "msm5xxx-mdocplus.h"

/* split-source-end: 5c974cc8819020a1 */
/* split-source: fed3f60777bbd1d1 */
#include "msm5xxx-companion-link.h"

/* split-source-end: fed3f60777bbd1d1 */
/* split-source: 019c0f3d66049004 */
#include "msm5xxx-boot-nand.h"

/* split-source-end: 019c0f3d66049004 */
/* split-source: c5b09e7d072b217c */
#include "msm5xxx-boot-control.h"

/* split-source-end: c5b09e7d072b217c */
/* split-source: 8787afc4d53ba93c */
#include "msm5xxx-boot-lcd-ports.h"

/* split-source-end: 8787afc4d53ba93c */
/* split-source: 360adce8bad9decd */
#include "msm5xxx-irq.h"

/* split-source-end: 360adce8bad9decd */
/* split-source: 3ab1f47e1b134318 */
#include "msm5xxx-timer-irq.h"

/* split-source-end: 3ab1f47e1b134318 */
/* split-source: 31060315f66f1a77 */
#include "msm5xxx-uart.h"

/* split-source-end: 31060315f66f1a77 */
/* split-source: abfb340abcdf14a6 */
#include "msm5xxx-uim.h"

/* split-source-end: abfb340abcdf14a6 */
/* split-source: 99e1be57d1b51efd */
#include "msm5xxx-gpio-irq.h"

/* split-source-end: 99e1be57d1b51efd */
/* split-source: 06d7e7508ee0b192 */
#include "msm5xxx-spi-nv.h"

/* split-source-end: 06d7e7508ee0b192 */
/* split-source: 3a2498fc03c42918 */
#include "msm5xxx-pmic-serial.h"

/* split-source-end: 3a2498fc03c42918 */
/* split-source: 0ac8f3b6b0049059 */
#include "msm5xxx-protected-nor.h"

/* split-source-end: 0ac8f3b6b0049059 */
/* split-source: c8894f792d474155 */
#include "msm5xxx-boot-status-nor.h"

/* split-source-end: c8894f792d474155 */
/* split-source: 986db7e57ab631c4 */
#include "msm5xxx-display-bridge.h"

/* split-source-end: 986db7e57ab631c4 */
/* split-source: e325f799c7ee5885 */
#include "msm5xxx-ma5-wt-engine.h"

/* split-source-end: e325f799c7ee5885 */
/* split-source: 05257ccbfbbe0b62 */
#include "msm5xxx-ma5-pcm-output.h"

/* split-source-end: 05257ccbfbbe0b62 */
/* split-source: 1d3bf1c361a9efa1 */
#include "msm5xxx-ma-hw-bridge.h"

/* split-source-end: 1d3bf1c361a9efa1 */
/* split-source: 31361535b11964fd */
#include "msm5xxx-ma-hw-translate.h"

/* split-source-end: 31361535b11964fd */
/* split-source: 4d6ca2aa98acbc7d */
#include "msm5xxx-ma2-hw-translate.h"

/* split-source-end: 4d6ca2aa98acbc7d */
/* split-source: 28e21c786396df9c */
#include "msm5xxx-ma3-hw-translate.h"

/* split-source-end: 28e21c786396df9c */
/* split-source: 9ccb67d2f2dcc345 */

#include "msm5xxx-ma2-audio.h"

/* split-source-end: 9ccb67d2f2dcc345 */
/* split-source: 4e7d5bf059dd43a0 */
#include "msm5xxx-ma3-audio.h"

/* split-source-end: 4e7d5bf059dd43a0 */
/* split-source: e7ca52856aa56557 */
#include "msm5xxx-ma3-render.h"

/* split-source-end: e7ca52856aa56557 */
/* split-source: d5acc1a0cdea1a0b */
#include "msm5xxx-ma3-stream.h"

/* split-source-end: d5acc1a0cdea1a0b */
/* split-source: a09182c78470ed19 */
#include "msm5xxx-audio-synth.h"

/* split-source-end: a09182c78470ed19 */
/* split-source: 7a10e9b9683b5be4 */
#include "msm5xxx-audio-request.h"

/* split-source-end: 7a10e9b9683b5be4 */
/* split-source: eb7d4652b6970797 */
#include "msm5xxx-tone.h"

/* split-source-end: eb7d4652b6970797 */
/* split-source: 54af2d2c1bb333fe */
#include "msm5xxx-rf-synth-device.h"

/* split-source-end: 54af2d2c1bb333fe */
/* split-source: c0a95ff830081dee */
#include "msm5xxx-poc-blocks.h"

/* split-source-end: c0a95ff830081dee */
/* split-source: 3de889fd56900d20 */
#include "msm5xxx-poc-irq-controller.h"

/* split-source-end: 3de889fd56900d20 */
/* split-source: 60f9ae2197626dbc */

#define TYPE_MSM5XXX_POC_MACHINE MACHINE_TYPE_NAME("msm5xxx-poc")

/* split-source-end: 60f9ae2197626dbc */
/* split-source: 2246c032729c2167 */

#define TYPE_MSM5XXX_24LCXX "msm5xxx-24lcxx"

/* split-source-end: 2246c032729c2167 */
/* split-source: 49b17d31c5c8f127 */

#define MSM5XXX_POC_MMIO_BASE 0x10000000

/* split-source-end: 49b17d31c5c8f127 */
/* split-source: 4df0b6bb7f543038 */
#define MSM5XXX_POC_MMIO_SIZE 0x1000

/* split-source-end: 4df0b6bb7f543038 */
/* split-source: b0d3a36cbf928a22 */
#define MSM5XXX_POC_NOR_SIZE (16 * MiB)

/* split-source-end: b0d3a36cbf928a22 */
/* split-source: 94a08afd8d8e9dae */
#define MSM5XXX_POC_NOR_MAX_SIZE (32 * MiB)

/* split-source-end: 94a08afd8d8e9dae */
/* split-source: bf427a057468d610 */
#define MSM5XXX_POC_NOR_MAX_REGIONS 4

/* split-source-end: bf427a057468d610 */
/* split-source: 08c403f6c12c5c4e */
#define MSM5XXX_POC_UPPER_NOR_BASE 0x02800000

/* split-source-end: 08c403f6c12c5c4e */
/* split-source: fa26ef36d1cf959e */
#define MSM5XXX_POC_UPPER_NOR_SIZE (8 * MiB)

/* split-source-end: fa26ef36d1cf959e */
/* split-source: 6009545b6a40342d */
#define MSM5XXX_POC_UPPER_NOR_SECTOR_SIZE 0x10000

/* split-source-end: 6009545b6a40342d */
/* split-source: 53ee3f33250910e0 */
#define MSM5XXX_POC_RAM_BASE 0x01000000

/* split-source-end: 53ee3f33250910e0 */
/* split-source: 44e2fdfb791f50c8 */
#define MSM5XXX_POC_HIGH_RAM_BASE 0x14000000

/* split-source-end: 44e2fdfb791f50c8 */
/* split-source: a6a4c6295403a268 */
#define MSM5XXX_POC_HIGH_RAM_END 0x14800000

/* split-source-end: a6a4c6295403a268 */
/* split-source: 26b9270f1e241727 */
#define MSM5XXX_POC_BOOTSTRAP_BASE 0x04800000

/* split-source-end: 26b9270f1e241727 */
/* split-source: e333376514b15bb4 */
#define MSM5XXX_POC_BOOTSTRAP_SIZE 0x1000

/* split-source-end: e333376514b15bb4 */
/* split-source: ce7682d3f1f24680 */
#define MSM5XXX_POC_MSM_BASE 0x03000000

/* split-source-end: ce7682d3f1f24680 */
/* split-source: 25d375165451f352 */
#define MSM5XXX_POC_MSM_SIZE (16 * MiB)

/* split-source-end: 25d375165451f352 */
/* split-source: 9a65a91a83b9a058 */
#define MSM5XXX_POC_IRAM_BASE 0x03800000

/* split-source-end: 9a65a91a83b9a058 */
/* split-source: c328dbb4bf0b57a8 */
#define MSM5XXX_POC_IRAM_SIZE (2 * MiB)

/* split-source-end: c328dbb4bf0b57a8 */
/* split-source: ba14dfd7ab6d455d */
#define MSM5XXX_POC_SBI_BASE 0x03000780

/* split-source-end: ba14dfd7ab6d455d */
/* split-source: 7b2723a5cb32ff91 */
#define MSM5XXX_POC_SBI_SIZE 0x11

/* split-source-end: 7b2723a5cb32ff91 */
/* split-source: 2876945ad56c098c */
#define MSM5XXX_POC_DC0_BASE 0x03000dc4

/* split-source-end: 2876945ad56c098c */
/* split-source: 6998c68daf67bb17 */
#define MSM5XXX_POC_DC0_SIZE 0x0e

/* split-source-end: 6998c68daf67bb17 */
/* split-source: b8a9eeb3335f12ee */
#define MSM5XXX_POC_DC0_DATA_OFFSET 0x08

/* split-source-end: b8a9eeb3335f12ee */
/* split-source: 3048c2b849e4e9b3 */
#define MSM5XXX_POC_DC0_START_OFFSET 0x0c

/* split-source-end: 3048c2b849e4e9b3 */
/* split-source: 41accd1b9071c0dc */
#define MSM5XXX_POC_LCD_APERTURE_BASE 0x02000000

/* split-source-end: 41accd1b9071c0dc */
/* split-source: 96fba5f5f8c9e148 */
#define MSM5XXX_POC_LCD_APERTURE_SIZE (8 * MiB)

/* split-source-end: 96fba5f5f8c9e148 */
/* split-source: ce09c97a2b1a75b4 */
#define MSM5XXX_POC_LCD_SIZE 0x1000

/* split-source-end: ce09c97a2b1a75b4 */
/* split-source: ad37d3b2976e393d */
/* shortcut: 200000 guest instructions of busy time; upgrade when the controller timing is identified. */
#define MSM5XXX_POC_LCD_BUSY_CYCLES 200000

/* split-source-end: ad37d3b2976e393d */
/* split-source: 182bc70102716335 */
#define MSM5XXX_POC_LCD_PORTS 4

/* split-source-end: 182bc70102716335 */
/* split-source: 4c9eb1b4f8a64ef6 */
#define MSM5XXX_POC_AUDIO_MAX_PORTS 256

/* split-source-end: 4c9eb1b4f8a64ef6 */
/* split-source: f7ddb01dc55337ac */
#define MSM5XXX_POC_AUDIO_MAX_SITES 192

/* split-source-end: f7ddb01dc55337ac */
/* split-source: ec1c82c6d0297aab */
#define MSM5XXX_POC_LCD_TRACE_BASE 0x10001000

/* split-source-end: ec1c82c6d0297aab */
/* split-source: fe0133e9b71ff6cd */
#define MSM5XXX_POC_LCD_TRACE_RECORD_SIZE 12

/* split-source-end: fe0133e9b71ff6cd */
/* split-source: 435d2777fbe0b575 */
#define MSM5XXX_POC_LCD_TRACE_CAPACITY 65536

/* split-source-end: 435d2777fbe0b575 */
/* split-source: 2398fc7fe8dd75f8 */
#define MSM5XXX_POC_LCD_TRACE_SIZE \
    (MSM5XXX_POC_LCD_TRACE_RECORD_SIZE * MSM5XXX_POC_LCD_TRACE_CAPACITY)

/* split-source-end: 2398fc7fe8dd75f8 */
/* split-source: 0e31f0ce7c00aacf */
#define MSM5XXX_POC_LCD_STREAM_RECORD_SIZE 16

/* split-source-end: 0e31f0ce7c00aacf */
/* split-source: 1193798fb49ea21c */
/* One split-lane 128x160 scanout can precede the first 33 ms virtual flush. */
#define MSM5XXX_POC_LCD_STREAM_CAPACITY 131072

/* split-source-end: 1193798fb49ea21c */
/* split-source: 485e71f5c270499d */
#define MSM5XXX_POC_LCD_STREAM_SIZE \
    (MSM5XXX_POC_LCD_STREAM_RECORD_SIZE * MSM5XXX_POC_LCD_STREAM_CAPACITY)

/* split-source-end: 485e71f5c270499d */
/* split-source: 7a183ee8a403d931 */
#define MSM5XXX_POC_LCD_STREAM_WRITE 1

/* split-source-end: 7a183ee8a403d931 */
/* split-source: 34e5a68fe4f0670f */
#define MSM5XXX_POC_LCD_STREAM_TELEMETRY 2

/* split-source-end: 34e5a68fe4f0670f */
/* split-source: a760f7b3ae0ba832 */
#define MSM5XXX_POC_DEVICE_STREAM_TELEMETRY 3

/* split-source-end: a760f7b3ae0ba832 */
/* split-source: 77f800fbfbebd2f2 */
#define MSM5XXX_POC_INPUT_STREAM_TELEMETRY 4

/* split-source-end: 77f800fbfbebd2f2 */
/* split-source: 70ea37a75d1dc024 */
#define MSM5XXX_POC_AUDIO_STREAM_WRITE 5

/* split-source-end: 70ea37a75d1dc024 */
/* split-source: 46a75e42ad4ad7a2 */
#define MSM5XXX_POC_AUDIO_STREAM_STATUS 6

/* split-source-end: 46a75e42ad4ad7a2 */
/* split-source: ac73f5bfd6ee583d */
#define MSM5XXX_POC_AUDIO_PCM_TELEMETRY 7

/* split-source-end: ac73f5bfd6ee583d */
/* split-source: e2ad6b8768cb4a94 */
#define MSM5XXX_POC_AUDIO_TIMING_TELEMETRY 8

/* split-source-end: e2ad6b8768cb4a94 */
/* split-source: ac6601f3d39a4ab2 */
#define MSM5XXX_POC_AUDIO_REJECT_TELEMETRY 9

/* split-source-end: ac6601f3d39a4ab2 */
/* split-source: d98d5967e05e07f1 */
#define MSM5XXX_POC_BOARD_STATUS_TELEMETRY 10

/* split-source-end: d98d5967e05e07f1 */
/* split-source: 0c6dd2363bf232d6 */
#define MSM5XXX_POC_AUDIO_DROP_TELEMETRY 11

/* split-source-end: 0c6dd2363bf232d6 */
/* split-source: 72c9126bb8bbd483 */
#define MSM5XXX_POC_HOST_BOARD_STATUS 0x81

/* split-source-end: 72c9126bb8bbd483 */
/* split-source: c3e7b7e2a2c51268 */
#define MSM5XXX_POC_AUDIO_STATUS_OVERFLOW 1

/* split-source-end: c3e7b7e2a2c51268 */
/* split-source: 1b5826fefb400376 */
#define MSM5XXX_POC_AUDIO_STATUS_RESET 2

/* split-source-end: 1b5826fefb400376 */
/* split-source: 3523de8be5610249 */
#define MSM5XXX_POC_AUDIO_STATUS_REJECTED 3

/* split-source-end: 3523de8be5610249 */
/* split-source: f9e75e1145ec4e96 */
#define MSM5XXX_POC_AUDIO_STATUS_NATIVE 4

/* split-source-end: f9e75e1145ec4e96 */
/* split-source: ccab8dc8deec99b0 */
#define MSM5XXX_POC_AUDIO_REJECT_SYNTH_EVENT 0x100u

/* split-source-end: ccab8dc8deec99b0 */
/* split-source: f030e88a89d00b0d */
#define MSM5XXX_POC_AUDIO_REJECT_SYNTH_CLOCK 0x101u

/* split-source-end: f030e88a89d00b0d */
/* split-source: cb8f9864e118bd6d */
#define MSM5XXX_POC_AUDIO_REJECT_DEADLINE 0x102u

/* split-source-end: cb8f9864e118bd6d */
/* split-source: 757111793be13c6a */
#define MSM5XXX_POC_AUDIO_REJECT_COMMAND_QUEUE 0x103u

/* split-source-end: 757111793be13c6a */
/* split-source: d77290e481b718fb */
#define MSM5XXX_POC_AUDIO_COMMAND_QUEUE_CAPACITY 4096u

/* split-source-end: d77290e481b718fb */
/* split-source: daf23dd14ab01d3d */
#define MSM5XXX_POC_AUDIO_PACKET_HEADER 32u

/* split-source-end: daf23dd14ab01d3d */
/* split-source: 70b91cf39f8f1163 */
#define MSM5XXX_POC_AUDIO_PACKET_SIZE \
    (MSM5XXX_POC_AUDIO_PACKET_HEADER + MSM5XXX_AUDIO_CHUNK_FRAMES * 4u)

/* split-source-end: 70b91cf39f8f1163 */
/* split-source: 7c443d60b74c4e97 */
#define MSM5XXX_POC_HOST_INPUT 0x80

/* split-source-end: 7c443d60b74c4e97 */
/* split-source: 7aab0249872acf4b */
#define MSM5XXX_POC_HOST_INPUT_SIZE 4

/* split-source-end: 7aab0249872acf4b */
/* split-source: d8da66f9c73e0a2b */
#define MSM5XXX_POC_HOST_INPUT_SIDEBAND_ROW UINT8_MAX

/* split-source-end: d8da66f9c73e0a2b */
/* split-source: a0fece8d50646bf4 */
#define MSM5XXX_POC_DMD5500_START 0x030f0124

/* split-source-end: a0fece8d50646bf4 */
/* split-source: 30f53d8e0150a059 */
#define MSM5XXX_POC_DMD5500_COMPLETION 0x030e01ae

/* split-source-end: 30f53d8e0150a059 */
/* split-source: 44fa9b26ea0c7cdf */
#define MSM5XXX_POC_DMD5500_FIRST 0x030e0000

/* split-source-end: 44fa9b26ea0c7cdf */
/* split-source: 22867cc53fc60b6e */
#define MSM5XXX_POC_DMD5500_SIZE 2

/* split-source-end: 22867cc53fc60b6e */
/* split-source: 920878b37a92e699 */

#define MSM5XXX_POC_DMD_PROGRAM_MAX_WORDS 8192

/* split-source-end: 920878b37a92e699 */
/* split-source: e22bc7d77495b76a */
#define MSM5XXX_POC_DMD5500_ROUTINE_SIZE 0x54

/* split-source-end: e22bc7d77495b76a */
/* split-source: 9d2fc7f9b8452a1e */
#define MSM5XXX_POC_DMD5500_MOVED_START 0x030f013a

/* split-source-end: 9d2fc7f9b8452a1e */
/* split-source: 96f7968727365d97 */
#define MSM5XXX_POC_DMD5500_MOVED_COMPLETION 0x030e01de

/* split-source-end: 96f7968727365d97 */
/* split-source: 9ab3e5ca6d6dd7f6 */
#define MSM5XXX_POC_DMD5500_MOVED_SIZE 0x70

/* split-source-end: 9ab3e5ca6d6dd7f6 */
/* split-source: 283df2b87d5d989b */
#define MSM5XXX_POC_DMD5500_DIAGNOSTIC_SIZE 0x84

/* split-source-end: 283df2b87d5d989b */
/* split-source: 957e388c39e7a413 */
#define MSM5XXX_POC_REX_CONTROLLER_SIZE 0x10

/* split-source-end: 957e388c39e7a413 */
/* split-source: 364c5320a042f294 */
#define MSM5XXX_POC_REX_C80_CONTROLLER_SIZE 0x1a

/* split-source-end: 364c5320a042f294 */
/* split-source: aae1cce9e2739aa0 */
#define MSM5XXX_POC_REX_C80_THREE_BANK_SIZE 0x4e

/* split-source-end: aae1cce9e2739aa0 */
/* split-source: 1e79e3883fb41703 */
#define MSM5XXX_POC_REX_MAX_BANKS 3

/* split-source-end: 1e79e3883fb41703 */
/* split-source: dd5d183535fd4379 */
#define MSM5XXX_POC_EEPROM_GPIO_SIZE 0x20

/* split-source-end: dd5d183535fd4379 */
/* split-source: 84f039bd8db0df48 */
#define MSM5XXX_POC_24LC256_PAGE_SIZE 64

/* split-source-end: 84f039bd8db0df48 */
/* split-source: eb14153cd65eac2b */
#define MSM5XXX_POC_RAW_NAND_DATA_BASE 0x02800000

/* split-source-end: eb14153cd65eac2b */
/* split-source: 0f86197d199885c7 */
#define MSM5XXX_POC_RAW_NAND_ADDRESS_BASE 0x02900000

/* split-source-end: 0f86197d199885c7 */
/* split-source: 04e4bf3f73207cae */
#define MSM5XXX_POC_RAW_NAND_COMMAND_BASE 0x02a00000

/* split-source-end: 04e4bf3f73207cae */
/* split-source: 35328a9fc51fabd3 */
#define MSM5XXX_POC_RAW_NAND_LOW_PORT_DATA_BASE 0x00800000

/* split-source-end: 35328a9fc51fabd3 */
/* split-source: 2d6a301702dea32f */
#define MSM5XXX_POC_RAW_NAND_LOW_PORT_ADDRESS_BASE 0x00900000

/* split-source-end: 2d6a301702dea32f */
/* split-source: 54aa37f49b4bba22 */
#define MSM5XXX_POC_RAW_NAND_LOW_PORT_COMMAND_BASE 0x00a00000

/* split-source-end: 54aa37f49b4bba22 */
/* split-source: 56a17651af2508b2 */
#define MSM5XXX_POC_RAW_NAND_MIDDLE_DATA_BASE 0x01800000

/* split-source-end: 56a17651af2508b2 */
/* split-source: 895bb7584b0ee709 */
#define MSM5XXX_POC_RAW_NAND_MIDDLE_ADDRESS_BASE 0x01900000

/* split-source-end: 895bb7584b0ee709 */
/* split-source: ec0c4be244af89ec */
#define MSM5XXX_POC_RAW_NAND_MIDDLE_COMMAND_BASE 0x01a00000

/* split-source-end: ec0c4be244af89ec */
/* split-source: 96014cb5392f3ac3 */
#define MSM5XXX_POC_RAW_NAND_DATA_SIZE (8 * MiB)

/* split-source-end: 96014cb5392f3ac3 */
/* split-source: 2df837c25fa89864 */
#define MSM5XXX_POC_RAW_NAND_PAGE_SIZE 0x200

/* split-source-end: 2df837c25fa89864 */
/* split-source: ea95af336efa2fda */
#define MSM5XXX_POC_RAW_NAND_PAGES_PER_BLOCK 0x20

/* split-source-end: ea95af336efa2fda */
/* split-source: 9839719f326c7183 */
#define MSM5XXX_POC_RAW_NAND_BUS_WIDTH 2

/* split-source-end: 9839719f326c7183 */
/* split-source: 2a365dac8e2c222d */
#define MSM5XXX_POC_RAW_NAND_STATUS_READY 0xc0

/* split-source-end: 2a365dac8e2c222d */
/* split-source: c4f55a06d2fb344e */
#define MSM5XXX_POC_RAW_NAND_STATUS_FAILED 0xc1

/* split-source-end: c4f55a06d2fb344e */
/* split-source: f399bea4bb33f98e */
#define MSM5XXX_POC_RAW_NAND_DRIVE "msm5xxx-raw-nand-main"

/* split-source-end: f399bea4bb33f98e */
/* split-source: a859b31dd343fe63 */


#define MSM5XXX_SMALL_NAND_WINDOW UINT32_C(0x200000)

/* split-source-end: a859b31dd343fe63 */
/* split-source: 8f5e08d934f7b584 */


/* shortcut: source-compatible virtual 16KiB/page32 class; physical part/timing
 * remain uncalibrated until independently measured. */
#define MSM5XXX_SPI_NV_BASE 0x03000660u

/* split-source-end: 8f5e08d934f7b584 */
/* split-source: a6318586afa4c0d7 */
#define MSM5XXX_SPI_NV_WINDOW 0x20u

/* split-source-end: a6318586afa4c0d7 */
/* split-source: 02bb9ed281b738ad */
#define MSM5XXX_SPI_NV_CAPACITY 0x4000u

/* split-source-end: 02bb9ed281b738ad */
/* split-source: f804fd9e626e3ee7 */




#define DMD5500_COMPLETION_NS 5000000

/* split-source-end: f804fd9e626e3ee7 */
/* split-source: 0834f1060b68d02a */


#define MSM5XXX_POC_INTERNAL_H

/* split-source-end: 0834f1060b68d02a */
/* split-source: 6e797e5cd0afeab7 */
OBJECT_DECLARE_SIMPLE_TYPE(MSM5xxxPOCMachineState, MSM5XXX_POC_MACHINE)

/* split-source-end: 6e797e5cd0afeab7 */
/* split-source: e8bb8b275ea281f0 */
OBJECT_DECLARE_SIMPLE_TYPE(MSM5xxx24LCxxState, MSM5XXX_24LCXX)

/* split-source-end: e8bb8b275ea281f0 */
/* split-source: 87e58df9b288bada */

struct MSM5xxx24LCxxState {
    I2CSlave parent_obj;
    BlockBackend *blk;
    uint8_t *data;
    uint32_t capacity;
    uint16_t address;
    uint16_t write_page_base;
    unsigned address_bytes;
    uint32_t dirty_start;
    uint32_t dirty_end;
};
/* split-source-end: 87e58df9b288bada */
/* split-source: 0e57cd2f3a1b5a0d */


typedef enum MSM5xxxPOCSBIStatus {
    MSM5XXX_POC_SBI_DISABLED,
    MSM5XXX_POC_SBI_OBSERVING,
    MSM5XXX_POC_SBI_CANDIDATE,
    MSM5XXX_POC_SBI_ACCEPTED,
    MSM5XXX_POC_SBI_REJECTED,
} MSM5xxxPOCSBIStatus;
/* split-source-end: 0e57cd2f3a1b5a0d */
/* split-source: aaed058e915cb675 */


typedef enum MSM5xxxPOCRawNandMode {
    MSM5XXX_POC_RAW_NAND_IDLE,
    MSM5XXX_POC_RAW_NAND_STATUS,
    MSM5XXX_POC_RAW_NAND_READ_MAIN,
    MSM5XXX_POC_RAW_NAND_READ_SPARE,
    MSM5XXX_POC_RAW_NAND_PROGRAM_MAIN,
    MSM5XXX_POC_RAW_NAND_PROGRAM_SPARE,
    MSM5XXX_POC_RAW_NAND_ERASE,
} MSM5xxxPOCRawNandMode;
/* split-source-end: aaed058e915cb675 */
/* split-source: 90cce0ff97b5a6fb */


typedef struct MSM5xxxPOCLCDPort {
    MSM5xxxPOCMachineState *machine;
    unsigned index;
} MSM5xxxPOCLCDPort;
/* split-source-end: 90cce0ff97b5a6fb */
/* split-source: da43e0e2a2cfd18d */
typedef struct {
    MSM5xxxPOCMachineState *machine;
    unsigned index;
} MSM5xxxPOCDMDProgramPort;
/* split-source-end: da43e0e2a2cfd18d */
/* split-source: 1c08a9778c680fdd */


typedef struct {
    MSM5xxxPOCMachineState *machine;
    bool moved;
    bool completion;
} MSM5xxxPOCDMD5500Port;
/* split-source-end: 1c08a9778c680fdd */
/* split-source: e2d80cbf151f9e71 */


enum {
    DMD_PROGRAM_IDLE, DMD_PROGRAM_HOLD, DMD_PROGRAM_STREAM,
    DMD_PROGRAM_READ_SETUP, DMD_PROGRAM_READ_EVEN,
    DMD_PROGRAM_READ_ODD, DMD_PROGRAM_DONE,
};
/* split-source-end: e2d80cbf151f9e71 */
/* split-source: 1bf6c89d8e8a38ca */


typedef struct {
    uint64_t reads[4];
    uint64_t writes[4];
} MSM5xxxPOCRegisterAccess;
/* split-source-end: 1bf6c89d8e8a38ca */
/* split-source: f2aed5c0ad445f6c */


typedef struct MSM5xxxPOCDspPort {
    uint32_t mailbox, response, irq_mask, pending;
    bool held, uploaded;
    MemoryRegion regions[4];
    struct { MSM5xxxPOCMachineState *machine; unsigned index; } context[4];
    uint8_t backing[4][0x4000];
    uint32_t host_audio_base, host_demod_base, host_readback_base;
    uint32_t host_status_address;
    uint16_t host_audio_address, host_audio_words[0x1000];
    uint16_t host_demod_address, host_demod_words[0x1000];
    uint16_t host_readback_address;
    uint8_t host_demod_status, host_readback_mode, host_status_value;
    MemoryRegion host_audio_region, host_demod_region;
    MemoryRegion host_readback_region, host_status_region;
    bool legacy_held, legacy_program, legacy_data, legacy_ready;
} MSM5xxxPOCDspPort;
/* split-source-end: f2aed5c0ad445f6c */
/* split-source: 2f8ef67fec2961e9 */


typedef struct {
    MemoryRegion region;
    QEMUTimer *timer;
    MSM5xxxPOCMachineState *machine;
    MSM5xxxUART registers;
    MSM5xxxUIMSlot *uim;
    hwaddr base;
    uint64_t last_ns, accepted;
    uint8_t last_byte;
    bool enabled, irq;
} MSM5xxxPOCUARTBlock;
/* split-source-end: 2f8ef67fec2961e9 */
/* split-source: 8f4c1fdcd3b20f69 */


typedef enum MSM5xxxPOCRexGateStatus {
    MSM5XXX_POC_REX_GATE_DISABLED,
    MSM5XXX_POC_REX_GATE_VECTOR_WAIT,
    MSM5XXX_POC_REX_GATE_WRAPPER_WAIT,
    MSM5XXX_POC_REX_GATE_HANDLER_WAIT,
    MSM5XXX_POC_REX_GATE_CALLBACK_WAIT,
    MSM5XXX_POC_REX_GATE_ACCEPTED,
} MSM5xxxPOCRexGateStatus;
/* split-source-end: 8f4c1fdcd3b20f69 */
/* split-source: b30e2f695e8bdcc0 */



typedef enum MSM5xxxPOCNORBootLayout {
    MSM5XXX_POC_NOR_BOOT_UNIFORM,
    MSM5XXX_POC_NOR_BOOT_BOTTOM,
    MSM5XXX_POC_NOR_BOOT_DUAL,
} MSM5xxxPOCNORBootLayout;
/* split-source-end: b30e2f695e8bdcc0 */
/* split-source: 7d991f73239cebbf */

struct MSM5xxxPOCMachineState {
    MachineState parent_obj;
    QEMUTimer *verification_pause_timer;
    int64_t verification_pause_ns;
    uint32_t external_ram_base, external_ram_size;
    uint32_t signal_memory_ranges[16];
    unsigned signal_memory_count;
    bool signal_memory_realized, standalone_boot_events, boot_dual_nor;
    bool boot_dual_nor_wide_lcd, boot_dual_nor_low_lcd;
    MemoryRegion signal_memory[8];
    bool boot_sbi_fifo;
    bool boot_power_key;
    uint32_t boot_wake_input;
    MemoryRegion boot_power_key_region;
    uint8_t *boot_power_key_backing;
    bool boot_rex_timer, boot_rex_pending;
    QEMUTimer *boot_rex_deadline;
    uint8_t boot_sbi_registers[2][64][128];
    struct {
        uint16_t command;
        uint8_t received;
        bool full, rejected, start, done;
    } boot_sbi_channel[2];
    MSM5xxxPOCDspPort dsp_port;
    bool boot_events_irq_level;
    uint32_t boot_nand_size, boot_nand_word, boot_nand_identity, boot_nand_peripherals;
    uint32_t boot_nand_data_port, boot_nand_lcd_id, boot_nand_byte_marker;
    bool a80_timer_enabled, a80_irq_level;
    uint8_t a80_arm, a80_clock_regs[0x18];
    MSM5xxxTimerIRQ a80_irq;
    MemoryRegion a80_controller, a80_arm_region;
    QEMUTimer *a80_timer;
    int64_t a80_clock_ns;
    uint32_t boot_control_ranges[32];
    unsigned boot_control_count;
    MSM5xxxBootNand boot_nand;
    BlockBackend *boot_nand_blk;
    uint8_t *boot_nand_media;
    MemoryRegion boot_low_ram, boot_high_ram, boot_control[16], boot_keys;
    MemoryRegion boot_presence, boot_nand_region, boot_events_region;
    bool boot_status_nor;
    uint32_t boot_status_nor_base;
    bool boot_status_nor_six_bit;
    bool serial_rf_synth;
    bool byte_dcs_lcd, boot_w18, boot_legacy_clock, boot_legacy_map, boot_legacy_services;
    uint32_t ldr_unaligned_start, ldr_unaligned_end;
    MemoryRegion boot_legacy_map_region[16];
    struct { MSM5xxxPOCMachineState *machine; unsigned index; } boot_legacy_map_port[16];
    uint8_t boot_legacy_map_data[16][0x8000];
    MemoryRegion boot_legacy_region;
    uint8_t boot_legacy_regs[0x5000];
    QEMUTimer *boot_legacy_deadline;
    QEMUTimer *boot_legacy_key_deadline;
    uint32_t boot_legacy_sbi[0x108 / 4];
    bool boot_legacy_key_armed;
    uint32_t boot_legacy_compare, boot_legacy_sleep_state;
    bool boot_legacy_compare_ready, boot_legacy_sleep_ready[2];
    MemoryRegion byte_dcs_region[2];
    struct { MSM5xxxPOCMachineState *machine; bool data; } byte_dcs_port[2];
    MemoryRegion boot_lcd_region[2];
    struct { MSM5xxxPOCMachineState *machine; bool data; } boot_lcd_context[2];
    uint8_t boot_nand_backing[0x1000], boot_events_backing[0x10000];
    uint16_t boot_lcd_selector, boot_lcd_registers[65536];
    uint16_t boot_lcd_control;
    uint16_t boot_bridge_registers[32768];
    uint32_t external_strap_value;
    bool external_cs09_enabled, external_cs0a_enabled;
    bool external_indexed_18;
    uint16_t external_indexed_18_selector;
    uint16_t external_indexed_18_registers[65536];
    MemoryRegion external_indexed_18_regions[2];
    struct { MSM5xxxPOCMachineState *machine; bool data; }
        external_indexed_18_context[2];
    bool external_dsp_memory;
    MemoryRegion external_dsp_region;
    bool external_window_08c, external_window_1a;
    bool experimental_contract_status_0b408;
    bool experimental_contract_window_0b;
    bool experimental_contract_window_18, experimental_contract_window_1c;
    bool external_uart, external_uart_tx_log;
    bool boot_upload_enabled;
    MemoryRegion boot_upload_region;
    MSM5xxxBootUpload boot_upload;
    bool external_lcd_18, external_lcd_1a, external_lcd_1c;
    bool external_lcd_1c_trace_addresses;
    bool external_lcd_18_window;
    bool external_lcd_18_dcs;
    uint32_t external_lcd_18_data_offset;
    uint32_t external_lcd_18_register_offset;
    uint16_t external_lcd_18_register_selector;
    uint16_t external_lcd_18_registers[65536];
    int64_t external_lcd_18_update_deadline;
    bool experimental_contract_lcd_1c_selector;
    bool gpio_ready_bit21;
    bool experimental_contract_gpio_bit9_low;
    bool experimental_contract_gpio_pmic_serial;
    bool pmic_control_enabled, pmic_control_realized;
    unsigned pmic_control_variant;
    uint8_t pmic_control_defaults[8];
    MemoryRegion pmic_control_regions[3];
    struct { MSM5xxxPOCMachineState *machine; uint32_t offset; } pmic_control_context[3];
    MemoryRegion gpio_bank_region;
    MemoryRegion msm_gpio_low_alias, msm_gpio_high_alias;
    MemoryRegion external_ram, external_cs09, external_cs0a;
    MemoryRegion external_strap_region;
    MemoryRegion external_window_region_08c, external_window_region_1a;
    MemoryRegion experimental_contract_status_0b408_region;
    MemoryRegion experimental_contract_region_0b;
    MemoryRegion experimental_contract_region_18, experimental_contract_region_1c;
    MemoryRegion external_uart_region, external_lcd_region[3];
    MemoryRegion external_lcd_1c_data_region;
    bool boot_output_580, boot_output_600, boot_output_880;
    bool boot_ebi_config;
    MSM5xxxBootControl boot_ebi_control;
    MemoryRegion boot_output_regions[4];
    uint32_t boot_output_values[4];
    struct { MSM5xxxPOCMachineState *machine; unsigned index; } external_lcd_context[3];
    uint8_t external_lcd_backing[3][0x1000];
    MemoryRegion external_lcd_18_window_region;
    uint8_t external_lcd_18_bounds[4];
    uint8_t external_lcd_18_bounds_seen;
    uint8_t external_lcd_18_cursor_x, external_lcd_18_cursor_y;
    uint16_t external_lcd_18_command;
    uint8_t external_lcd_18_parameter_index;
    uint8_t external_lcd_18_parameters_left;
    bool external_lcd_18_parameter_valid;
    bool external_lcd_18_window_valid;
    uint8_t experimental_contract_status_0b408_backing[2];

    ARMCPU *cpu;
    uint32_t reset_callbacks;
    uint32_t last_reset_callback_pc;
    uint32_t ram_base;
    uint32_t initial_sp;
    uint32_t watchdog_register;
    uint32_t watchdog_mask;
    uint32_t watchdog_timeout_ms;
    uint8_t watchdog_backing;
    bool watchdog_high;
    bool watchdog_armed;
    int64_t watchdog_last_edge_ns;
    QEMUTimer *watchdog_timer;
    MemoryRegion watchdog_region;
    bool memory_profile_enabled;
    uint32_t ram_reserved_base, ram_reserved_size;
    MemoryRegion ram_low_alias, ram_high_alias;
    MemoryRegion nor;
    uint32_t primary_nor_size;
    bool whole_primary_x16_enabled, whole_primary_x16_realized;
    uint32_t whole_primary_x16_size, whole_primary_x16_sector;
    uint16_t whole_primary_x16_id0, whole_primary_x16_id1;
    uint32_t whole_primary_x16_region_count;
    uint32_t whole_primary_x16_block_count[MSM5XXX_POC_NOR_MAX_REGIONS];
    uint32_t whole_primary_x16_region_size[MSM5XXX_POC_NOR_MAX_REGIONS];
    bool primary_x16_nor_enabled;
    uint32_t primary_x16_nor_base;
    uint32_t primary_x16_nor_size;
    uint32_t primary_x16_nor_sector_size;
    uint32_t primary_x16_nor_region_count;
    uint32_t primary_x16_nor_block_count[MSM5XXX_POC_NOR_MAX_REGIONS];
    uint32_t primary_x16_nor_region_size[MSM5XXX_POC_NOR_MAX_REGIONS];
    uint16_t primary_x16_nor_id0;
    uint16_t primary_x16_nor_id1;
    bool primary_x16_page_program;
    bool primary_x16_write_while_suspended;
    bool record_x16_nor_enabled;
    uint32_t record_x16_nor_base;
    uint32_t record_x16_nor_size;
    uint32_t record_x16_nor_sector_size;
    bool record_x16_nor_explicit_ids;
    uint16_t record_x16_nor_id0;
    uint16_t record_x16_nor_id1;
    MemoryRegion record_x16_nor_alias;
    bool mapped_primary_x16_nor_enabled;
    uint32_t mapped_primary_x16_nor_base;
    uint32_t mapped_primary_x16_nor_size;
    uint32_t mapped_primary_x16_nor_sector_size;
    /* The mutually exclusive direct CFI01/CFI02 profiles share geometry. */
    bool intel_x16_nor_enabled;
    /* Bottom-boot part with 0x41 page programming, mapped right above RAM. */
    bool intel_x16_boot_page;
    bool intel_adjacent_nv, intel_adjacent_x16;
    bool sharp_primary_nv, sharp_nv_wp_high, sharp_nv_status_mirror;
    uint32_t intel_x16_nor_base;
    uint32_t intel_x16_nor_size;
    uint32_t intel_x16_nor_sector_size;
    uint16_t intel_x16_nor_id0;
    uint16_t intel_x16_nor_id1;
    MemoryRegion intel_x16_nor_data_alias;
    bool amd_x16_nor_enabled;
    bool amd_adjacent_nv;
    uint16_t amd_x16_nor_options;
    bool fujitsu_x16_nor_enabled;
    uint32_t secondary_primary_size;
    uint32_t secondary_nor_base;
    uint32_t secondary_nor_size;
    uint16_t secondary_nor_id0;
    uint16_t secondary_nor_id1;
    MSM5xxxPOCNORBootLayout secondary_nor_boot_layout;
    MemoryRegion secondary_nor_alias;
    bool upper_x8_nor_enabled;
    bool upper_x16_nor_enabled;
    uint32_t upper_nor_base;
    bool raw_nand_main_enabled;
    uint32_t raw_nand_data_address;
    uint32_t raw_nand_address_address;
    uint32_t raw_nand_command_address;
    uint32_t raw_nand_data_size;
    uint32_t raw_nand_page_size;
    uint32_t raw_nand_pages_per_block;
    uint8_t raw_nand_bus_width;
    BlockBackend *raw_nand_blk;
    uint8_t *raw_nand_backing;
    uint8_t *raw_nand_program;
    MSM5xxxPOCRawNandMode raw_nand_mode;
    uint8_t raw_nand_status;
    uint8_t raw_nand_address_bytes[3];
    unsigned raw_nand_address_count;
    uint32_t raw_nand_cursor;
    uint32_t raw_nand_page_base;
    bool raw_nand_cursor_valid;
    bool raw_nand_spare_selected;
    uint64_t raw_nand_reads;
    uint64_t raw_nand_writes;
    uint64_t raw_nand_rejections;
    MemoryRegion raw_nand_data;
    MemoryRegion raw_nand_address;
    MemoryRegion raw_nand_command;
    MemoryRegion raw_nand_ready;
    uint32_t raw_nand_ready_address, raw_nand_ready_mask;
    MemoryRegion bootstrap;
    MemoryRegion msm;
    bool small_nand_enabled;
    bool small_nand_split_ports;
    bool small_nand_ready_active_high;
    uint32_t small_nand_data, small_nand_ale, small_nand_cle;
    uint32_t small_nand_ready_address, small_nand_ready_mask;
    uint32_t small_nand_idle_reset_ns;
    MSM5xxxNandPartConfig small_nand_part_cfg;
    MSM5xxxSmallPageNand small_nand;
    BlockBackend *small_nand_blk;
    uint8_t *small_nand_raw;
    QEMUTimer *small_nand_timer;
    MemoryRegion small_nand_io, small_nand_ale_io, small_nand_cle_io,
                 small_nand_ready_io;
    uint64_t small_nand_persisted, small_nand_errors, small_nand_persists;
    uint64_t small_nand_trace_count;
    uint32_t small_nand_ready_trace_count;
    bool mdocplus_enabled;
    uint32_t mdocplus_base;
    MSM5xxxMDocPlus mdocplus;
    BlockBackend *mdocplus_blk;
    uint8_t *mdocplus_raw;
    MemoryRegion mdocplus_io;
    uint32_t companion_status;
    uint32_t companion_base;
    MSM5xxxCompanionLink companion;
    MemoryRegion companion_status_io;
    MemoryRegion companion_lane_io;
    MemoryRegion sbi;
    MemoryRegion decoder_output_region, combiner_position_region;
    MemoryRegion decoder_register_region;
    char *decoder_sync_description;
    bool decoder_sync_enabled, decoder_sync_have_frame, combiner_position_latched;
    uint32_t combiner_position_reader, combiner_roll_isr, decoder_sync_consumer;
    uint64_t decoder_sync_epoch, decoder_sync_roll, decoder_sync_frames;
    uint64_t decoder_sync_reads, decoder_sync_overruns, combiner_position_latches;
    uint16_t decoder_sync_words[14], combiner_position_snapshot;
    uint8_t decoder_sync_message[MSM5XXX_SYNC_MAX_BYTES], decoder_sync_message_length;
    unsigned decoder_sync_cursor;
    bool decoder_register_model;
    uint16_t decoder_register_word_count;
    unsigned decoder_register_command_cursor;
    MSM5xxxPOCRegisterAccess decoder_register_access[0x83];
    char *decoder_traffic_description;
    char *decoder_traffic_frame_description;
    bool decoder_traffic_enabled;
    bool decoder_traffic_frame_enabled;
    bool decoder_traffic_response_enabled, decoder_traffic_response_seen;
    MSM5xxxTrafficResponse decoder_traffic_response;
    uint64_t decoder_traffic_acks, decoder_traffic_ack_rejections;
    uint64_t decoder_traffic_response_frames;
    bool traffic_service_enabled, traffic_service_request_valid, traffic_service_tx_seen;
    uint32_t traffic_service_route[4], traffic_service_reject_reason;
    uint8_t traffic_service_request_sequence, traffic_service_next_sequence;
    uint8_t traffic_service_revision;
    uint16_t traffic_service_option;
    uint64_t traffic_service_requests, traffic_service_rejections, traffic_service_duplicates;
    char *traffic_service_description;
    uint8_t tx_traffic_bytes[24], tx_traffic_length, tx_traffic_expected;
    bool tx_traffic_open;
    uint8_t decoder_traffic_frame[24];
    uint32_t decoder_traffic_route[8], decoder_traffic_reject_reason;
    uint16_t decoder_traffic_words[MSM5XXX_TRAFFIC_MAX_WORDS];
    unsigned decoder_traffic_count;
    uint64_t decoder_traffic_frames, decoder_traffic_reads;
    uint64_t decoder_traffic_crc_passes, decoder_traffic_crc_failures;
    uint64_t decoder_traffic_frame_rejections;
    char *decoder_paging_description;
    bool decoder_paging_enabled, decoder_paging_started;
    uint32_t decoder_paging_isr, decoder_paging_reader, decoder_paging_status;
    uint32_t decoder_paging_initializer, decoder_paging_count, decoder_paging_consumer;
    uint32_t decoder_paging_cache, decoder_paging_layout;
    uint8_t decoder_paging_messages[MSM5XXX_PAGING_MESSAGES][MSM5XXX_PAGING_MAX_BYTES];
    uint8_t decoder_paging_lengths[MSM5XXX_PAGING_MESSAGES];
    uint64_t decoder_radio_tick, decoder_paging_frames, decoder_paging_bootstraps;
    MemoryRegion decoder_init_region;
    QEMUTimer *decoder_init_timer;
    char *decoder_init_description;
    bool decoder_init_enabled, decoder_init_active, decoder_init_done;
    uint32_t decoder_init_reader, decoder_init_write_pc, decoder_init_isr;
    uint32_t decoder_init_mask, decoder_init_reject_reason;
    uint64_t decoder_init_delay_ns, decoder_init_fires, decoder_init_rejections;
    char *tx_init_description;
    QEMUTimer *tx_init_timer;
    uint32_t tx_init_route[7];
    uint64_t tx_init_delay_ns, tx_init_fires, tx_init_cancels;
    uint64_t tx_frame_period_ns, tx_frame_fires, tx_frame_overruns;
    int64_t tx_init_deadline;
    bool tx_init_enabled, tx_init_active, tx_init_seen, tx_init_owned_pending;
    bool tx_frame_running;
    uint8_t tx_init_last_mode;
    MemoryRegion tx_fifo_region;
    MSM5xxxAccess tx_access;
    uint32_t tx_fifo_mode_base, tx_fifo_writer;
    uint32_t tx_fifo_reject_reason, tx_fifo_reject_pc;
    uint64_t tx_fifo_rejections;
    uint8_t tx_fifo_bytes[12], tx_fifo_length, tx_power_level;
    bool tx_fifo_enabled, tx_fifo_open, tx_fifo_rejected;
    MSM5xxxPagingStream access_paging;
    uint64_t access_ack_queued, access_ack_encoded, access_ack_rejections;
    uint64_t access_ack_resets;
    uint32_t access_ack_reject_reason;
    uint8_t access_station_sequence, access_assignment_code;
    bool access_response_probe, access_response_blocked;
    MSM5xxxFingers fingers;
    MemoryRegion finger_region;
    MemoryRegion finger_status_region;
    bool finger_enabled;
    bool searcher_register_model;
    char *searcher_register_inputs_description;
    bool search1_cancel_pending;
    MSM5xxxPOCRegisterAccess searcher_register_access[3][0x88];
    uint32_t finger_masks_i, finger_masks_q;
    uint64_t finger_latches, finger_reads, finger_fallback_writes;
    MemoryRegion search1_region;
    QEMUTimer *search1_timer;
    bool search1_enabled, search1_active, search1_have_results, search1_rejected;
    uint32_t search1_position, search1_pending_position;
    uint8_t search1_packet[MSM5XXX_SEARCH1_PARAMETERS];
    bool search1_conditional, search1_config_valid, search1_config_known;
    uint8_t search1_verified_config[4];
    unsigned search1_sub, search1_selector;
    uint16_t search1_results[8], search1_pending_results[8];
    uint64_t search1_submits, search1_completions, search1_result_reads;
    uint64_t search1_rejections;
    uint32_t search1_reject_reason, search1_reject_pc;
    uint32_t search1_reject_access, search1_reject_value;
    uint64_t search1_aborts;
    MemoryRegion search2_region;
    MSM5xxxSearch2 search2;
    QEMUTimer *search2_timer;
    bool search2_virtual;
    uint32_t search2_position, search2_pending_position, search2_pilot_phase;
    uint16_t search2_peak_energy;
    uint16_t virtual_service_energy;
    bool virtual_service_off;
    uint32_t searcher_irq_callback_slot, searcher_irq_callback;
    uint32_t searcher_irq_mask;
    uint16_t search2_samples[8];
    uint64_t search2_delay_ns;
    uint64_t search2_submits, search2_completions, search2_result_reads;
    uint64_t search2_rejections;
    uint32_t search2_reject_pc, search2_reject_value;
    uint32_t search2_reject_reason, search2_reject_expected_pc;
    bool search2_rejected;
    MemoryRegion dc0;
    MemoryRegion lcd_aperture;
    MemoryRegion audio_packet_port;
    MemoryRegion lcd029_region;
    bool lcd029_enabled, lcd029_realized;
    uint8_t lcd029_backing[0x38];
    uint64_t lcd029_reads, lcd029_writes;

    MemoryRegion audio_opaque;
    MemoryRegion audio_ram_overlap;
    bool audio_ram_overlap_enabled;
    MemoryRegion lcd[MSM5XXX_POC_LCD_PORTS];
    MemoryRegion lcd_trace;
    MemoryRegion board_revision;
    bool dmd_programming_enabled, dmd_programming_mapped;
    bool dmd_program_readback_760;
    uint16_t *dmd_program_words;
    unsigned dmd_program_word_count;
    unsigned dmd_program_phase, dmd_program_even_reads, dmd_program_odd_reads;
    unsigned dmd_program_data_port;
    bool dmd_program_status_pending;
    MemoryRegion dmd_program_region[5];
    MSM5xxxPOCDMDProgramPort dmd_program_port[5];
    MemoryRegion dmd_5500_status;
    MemoryRegion dmd_5500_start[2];
    MemoryRegion dmd_5500_completion[2];
    MSM5xxxPOCDMD5500Port dmd_5500_port[4];
    MemoryRegion sio_dte_region;
    MemoryRegion *sio_dte_source;
    bool sio_dte_source_ref;
    hwaddr sio_dte_source_offset;
    uint32_t sio_dte_address;
    uint8_t sio_dte_mask, sio_dte_level;
    MemoryRegion board_status_input;
    /* Optional second independent byte input; unmasked bits are real GPIO. */
    MemoryRegion board_status_input_peer;
    /* shortcut: two status endpoints; upgrade when another source-closed
     * physical input must coexist with both. */
    uint32_t board_status_peer_address;
    uint8_t board_status_peer_mask, board_status_peer_level;
    uint32_t board_status_peer_events, board_status_peer_rejections;
    MemoryRegion gpio_accessory_input;
    MemoryRegion matrix_input;
    MemoryRegion matrix_input_encoded_row;
    MemoryRegion mmio;
    qemu_irq cpu_irq;
    qemu_irq cpu_fiq;
    uint32_t value;
    uint64_t reads;
    uint64_t writes;
    bool irq_level;
    bool external_intel_nv;
    uint32_t external_intel_fields[6];
    MemoryRegion external_intel_probe;
    bool external_intel_id_mode;
    bool sbi_a00_enabled;
    MemoryRegion sbi_a00, sbi_a80;
    uint8_t sbi_a00_backing[0x18];
    uint16_t sbi_a00_queue[3];
    unsigned sbi_a00_count;
    uint32_t sbi_a00_completion;
    bool sbi_enabled;
    uint8_t sbi_backing[MSM5XXX_POC_SBI_SIZE];
    MSM5xxxPOCSBIStatus sbi_status;
    unsigned sbi_bootstrap_phase;
    unsigned sbi_validation_phase;
    uint16_t sbi_control;
    bool sbi_started;
    bool sbi_read_pending;
    bool sbi_read_full;
    MSM5xxxPmic pmic;
    unsigned sbi_board_adc_phase;
    uint16_t sbi_board_adc_selector;
    uint64_t sbi_board_adc_responses;
    uint64_t sbi_reads;
    uint64_t sbi_writes;
    uint8_t dc0_backing[MSM5XXX_POC_DC0_SIZE];
    unsigned dc0_board_adc_phase;
    uint64_t dc0_board_adc_responses;
    /* Optional source-qualified direct raster, disjoint from serial ports.
     * SPI registers are raw backing only; no receiver/ID response is modeled. */
    bool direct_lcd_enabled;
    MemoryRegion direct_lcd_vram, direct_lcd_control;
    uint8_t direct_lcd_pixels[0x12e80];
    uint8_t direct_lcd_registers[0x28];
    uint8_t lcd_aperture_backing[MSM5XXX_POC_LCD_APERTURE_SIZE];
    uint64_t lcd_aperture_reads;
    uint64_t lcd_aperture_writes;
    MSM5xxxPOCLCDPort lcd_port[MSM5XXX_POC_LCD_PORTS];
    uint8_t lcd_backing[MSM5XXX_POC_LCD_PORTS][MSM5XXX_POC_LCD_SIZE];
    uint64_t lcd_reads[MSM5XXX_POC_LCD_PORTS];
    uint64_t lcd_writes[MSM5XXX_POC_LCD_PORTS];
    bool lcd_busy[MSM5XXX_POC_LCD_PORTS];
    bool lcd_status_active[MSM5XXX_POC_LCD_PORTS];
    bool lcd_status_read_pending[MSM5XXX_POC_LCD_PORTS];
    bool lcd_busy_timing_started[MSM5XXX_POC_LCD_PORTS];
    uint64_t lcd_busy_started[MSM5XXX_POC_LCD_PORTS];
    bool lcd_trace_enabled;
    bool lcd_trace_overflow;
    bool verification_lossless;
    uint64_t verification_stream_drops;
    uint32_t lcd_trace_count;
    uint8_t *lcd_trace_backing;
    char *lcd_trace_chardev;
    CharFrontend lcd_trace_chr;
    char *input_chardev;
    CharFrontend input_chr;
    GByteArray *lcd_trace_buffer;
    bool display_native;
    MSM5xxxDisplayBridge *display_bridge;
    QEMUTimer *lcd_trace_timer;
    MSM5xxxPOCUARTBlock uart_blocks[2];
    bool uim_present;
    char *uim_storage;
    MSM5xxxUIMSlot uim_slot;
    bool uart_console_enabled, uart_console_mapped, uart_console_rejected;
    bool uart_console_realized;
    bool uart_console_halfword_controls;
    uint16_t uart_console_ipr;
    bool uart_console_initialized, uart_console_tx_enabled, uart_console_rx_enabled;
    bool uart_console_empty;
    uint32_t uart_console_base;
    uint8_t uart_console_config, uart_console_cr_step;
    uint8_t uart_console_mr2, uart_console_csr, uart_console_imr;
    uint8_t uart_console_register_width, uart_console_tfwr_width, uart_console_expected_csr;
    uint16_t uart_console_mr1, uart_console_tfwr, uart_console_rfwr;
    uint64_t uart_console_accepted;
    uint8_t uart_console_last_byte;
    const char *uart_console_reject_reason;
    MemoryRegion uart_console_region;
    bool ready_poll_enabled, ready_poll_control_enabled, ready_poll_lcd_enabled;
    uint32_t ready_status_address, ready_pulse_address, ready_control_address;
    bool board_revision_enabled;
    uint32_t board_revision_address;
    uint32_t board_revision_value;
    bool dmd_5500_enabled;
    bool dmd_5500_pending, dmd_5500_complete, dmd_5500_moved;
    QEMUTimer *dmd_5500_timer;
    uint64_t dmd_5500_starts;
    uint64_t dmd_5500_responses;
    uint64_t dmd_5500_rejections;
    bool board_status_input_enabled;
    uint32_t board_status_input_address;
    uint32_t board_status_input_descriptor;
    uint8_t board_status_input_mask;
    uint8_t board_status_input_default;
    uint8_t board_status_input_backing;
    uint8_t board_status_input_level;
    uint32_t board_status_input_events;
    uint32_t board_status_input_rejections;
    bool gpio_input_edge_irq_enabled;
    uint32_t gpio_input_edge_group, gpio_input_edge_vector, gpio_input_edge_callback;
    uint32_t gpio_input_edge_parent_slot, gpio_input_edge_parent_handler;
    bool matrix_input_gpio;
    uint32_t matrix_input_gpio_port[3];
    uint8_t matrix_input_gpio_mask[3];
    bool matrix_input_wires;
    bool matrix_input_external_wires;
    bool matrix_input_external_active_high;
    bool matrix_input_encoded;
    bool matrix_input_encoded_aliases;
    uint32_t matrix_input_encoded_row_site;
    uint32_t matrix_input_encoded_row_site2;
    uint32_t matrix_input_encoded_col_site;
    uint32_t matrix_input_encoded_col_site2;
    uint32_t matrix_input_encoded_idle_site;
    uint32_t matrix_input_encoded_aux_site;
    uint32_t matrix_input_wire_port[3];
    uint32_t matrix_input_wire_control[3];
    uint32_t matrix_input_wire_sense_override;
    uint32_t matrix_input_wire_pc_sites[8];
    unsigned matrix_input_wire_pc_site_count;
    uint16_t matrix_input_wire_mask[3];
    uint8_t matrix_input_wire_row_map[8];
    bool matrix_input_wire_row_map_enabled;
    bool matrix_input_wire_sense_bitmap_enabled;
    uint32_t matrix_key_irq_slot, matrix_key_irq_callback;
    uint16_t matrix_key_irq_mask;
    bool matrix_input_halfword;
    bool matrix_contact_input_enabled;
    uint32_t matrix_contact_input_address;
    uint8_t matrix_contact_input_mask;
    uint8_t matrix_contact_input_level;
    uint16_t matrix_input_row_mask; /* Zero retains the legacy six-row class. */
    uint32_t matrix_input_descriptor;
    uint32_t matrix_input_presence_site;
    bool matrix_input_enabled;
    uint32_t matrix_input_address;
    uint32_t matrix_input_sense_site;
    uint8_t matrix_input_no_key;
    uint8_t matrix_input_reset;
    uint8_t matrix_input_backing;
    bool matrix_input_host_enabled;
    uint8_t matrix_input_row_register;
    uint8_t matrix_input_rows;
    uint8_t matrix_input_sideband_mask;
    uint32_t matrix_input_sense_bitmap;
    bool matrix_input_pressed;
    uint8_t matrix_input_row;
    uint8_t matrix_input_sense;
    uint8_t matrix_input_buffer[MSM5XXX_POC_HOST_INPUT_SIZE];
    unsigned matrix_input_buffer_length;
    uint8_t matrix_input_ack[MSM5XXX_POC_LCD_STREAM_RECORD_SIZE];
    unsigned matrix_input_ack_length;
    unsigned matrix_input_ack_offset;
    guint matrix_input_ack_watch;
    uint64_t matrix_input_host_events;
    uint64_t matrix_input_active_reads;
    uint64_t matrix_input_rejections;
    uint32_t audio_irq_route[10];
    bool audio_irq_configured;
    bool audio_irq_byte_count;
    bool audio_irq_asserted;
    uint32_t audio_irq_gate_status;
    uint32_t audio_irq_assertions;
    bool audio_enabled;
    /* Compatibility gate for MA3 GPIO IRQ; set by the accepted port layout. */
    bool audio_sites_enabled;
    bool tone_enabled;
    bool tone_log_enabled;
    MemoryRegion tone_region;
    MSM5xxxTone tone;
    QEMUTimer *tone_timer;
    uint64_t tone_register_writes;
    bool audio_ma2;
    bool audio_ma3;
    bool audio_ma5;
    bool audio_shared_lcd;
    uint64_t ma5_byte_ns;
    uint64_t ma5_clki_hz;
    uint64_t ma5_target_rate_hz;
    char *ma2_hw_dll, *ma3_hw_dll, *ma5_hw_dll;
    char *ma_hw_helper, *ma_hw_wine, *ma7_hw_so, *ma7_hw_fallback_so, *ma7_ma5_rom;
    MSM5xxxMAHwBridge *ma_hw;
    MSM5xxxMAHwTranslate ma_hw_translate;
    MSM5xxxMA2HwTranslate ma2_hw_translate;
    MSM5xxxMA3HwTranslate ma3_hw_translate;
    uint64_t ma_hw_horizon_ns, ma_hw_retimed, ma_hw_max_late_ns;
    uint64_t ma_hw_counters_logged;
    QEMUTimer *ma_hw_timer;
    bool ma_hw_reported, ma_hw_stream_source, ma_hw_output_started;
    uint64_t ma_hw_epoch, ma_hw_sequence, ma_hw_frame, ma_hw_source_epoch;
    bool ma5_pcm_output_enabled;
    bool ma5_pcm_output_failed;
    bool ma5_pcm_output_reported;
    bool ma5_pcm_resync_pending;
    bool ma5_pcm_initialized;
    uint64_t ma5_pcm_timeline_gaps;
    uint64_t ma5_fm_admitted_logged, ma5_fm_skipped_logged;
    uint64_t ma5_wt_admitted_logged, ma5_wt_skipped_logged, ma5_invalid_logged;
    uint64_t ma5_fm_wave_uploads_logged, ma5_fm_wave_rejects_logged;
    int16_t ma5_pcm_storage[MSM5XXX_AUDIO_MAX_FRAMES][2];
    MSM5xxxMA5PCMOutput ma5_pcm_output;
    MA5WTEngine *ma5_wt_engine;
    MSM5xxxMA5Device ma5_device;
    uint32_t ma5_irq_route[18];
    bool ma5_irq_configured, ma5_irq_qualified, ma5_irq_level;
    uint16_t ma5_gpio_pending[3], ma5_parent_pending;
    uint32_t ma5_commit_traces;
    uint32_t ma5_irq_gate_status, ma5_irq_assertions, ma5_gpio_acks, ma5_parent_acks, ma5_chip_reads;
    MemoryRegion ma5_trigger_region;
    uint32_t ma3_gpio_irq_route[11];
    bool ma3_gpio_irq_configured, ma3_gpio_irq_qualified, ma3_gpio_irq_level;
    bool ma3_gpio_irq_callback_seen;
    uint16_t ma3_gpio_pending[3], ma3_parent_pending;
    uint32_t ma3_gpio_irq_gate_status, ma3_gpio_irq_assertions;
    uint32_t ma3_gpio_acks, ma3_parent_acks;
    bool audio_pcm_enabled;
    bool experimental_audio_readback;
    bool audio_readback_rejection_reported;
    MSM5xxxAudioReadback audio_readback;
    MSM5xxxAudioPacketSink audio_packet_sink;
    uint8_t audio_packet_index, audio_packet_control;
    uint8_t audio_packet_mode, audio_packet_init[4][2];
    uint8_t audio_packet_init_valid;
    bool audio_packet_fault, audio_packet_reported;
    bool audio_packet_fifo_empty_known;
    bool audio_packet_sequence, audio_packet_reset_armed, audio_packet_ready;
    bool audio_packet_clear_pulse, audio_packet_clear_armed;
    unsigned audio_packet_trace_count;
    uint32_t audio_base;
    uint8_t audio_data_offset;
    uint8_t audio_index;
    uint8_t audio_backing[MSM5XXX_POC_AUDIO_MAX_PORTS];
    uint8_t audio_command_pending[MSM5XXX_MA2_FM_FIFO_COUNT]
                                 [MSM5XXX_POC_AUDIO_COMMAND_QUEUE_CAPACITY];
    uint16_t audio_command_pending_read[MSM5XXX_MA2_FM_FIFO_COUNT];
    uint16_t audio_command_pending_write[MSM5XXX_MA2_FM_FIFO_COUNT];
    uint16_t audio_command_pending_count[MSM5XXX_MA2_FM_FIFO_COUNT];
    uint32_t audio_stream_order;
    uint32_t audio_stream_dropped;
    uint32_t audio_wave_trace_dropped;
    uint32_t audio_stream_reject_code;
    uint64_t audio_stream_reset_epoch;
    uint8_t audio_stream_status_pending;
    bool audio_stream_started;
    bool audio_stream_rejected;
    bool audio_reset_initialized;
    char *audio_stream_chardev;
    CharFrontend audio_stream_chr;
    uint8_t audio_pcm_packet[MSM5XXX_POC_AUDIO_PACKET_SIZE];
    unsigned audio_pcm_length;
    unsigned audio_pcm_offset;
    guint audio_pcm_watch;
    bool audio_pcm_failed;
    AudioBackend *audio_backend;
    SWVoiceOut *audio_voice;
    int16_t audio_backend_pcm[MSM5XXX_AUDIO_CHUNK_FRAMES][2];
    unsigned audio_backend_pcm_length;
    unsigned audio_backend_pcm_offset;
    QemuMutex audio_synth_lock;
    QemuMutex audio_core_lock;
    bool audio_synth_lock_initialized;
    bool audio_core_lock_initialized;
    bool audio_output_started;
    MSM5xxxAudioSynth audio_synth;
    MSM5xxxMA2Audio ma2_audio;
    MSM5xxxMA2PCM ma2_pcm;
    uint64_t ma2_mix_origin;
    MSM5xxxMA3Audio ma3_audio;
    MSM5xxxMA3Renderer ma3_renderer;
    MSM5xxxMA3StreamEngine ma3_stream;
    uint64_t ma3_mix_origin;
    uint32_t ma3_bus_log_count;
    QEMUTimer *ma3_audio_timer;
    QEMUTimer *ma2_audio_timer;
    QEMUTimer *ma5_audio_timer;
    uint64_t ma2_audio_events;
    uint64_t ma2_audio_gate_offs;
    uint64_t ma2_audio_ends;
    bool ma2_audio_timer_rejected;
    bool rex_irq_enabled;
    bool rex_irq_c80;
    bool legacy_cdma;
    uint32_t legacy_masks_i, legacy_masks_q;
    MemoryRegion legacy_pn_reset;
    MemoryRegion legacy_finger_status;
    uint32_t legacy_search_hits;
    MemoryRegion legacy_rf_gpio;
    uint32_t legacy_rf_shift, legacy_rf_integer;
    uint8_t legacy_rf_reference;
    uint16_t legacy_cell_channel;
    uint8_t legacy_rf_bits;
    bool legacy_rf_integer_valid, legacy_rf_tuned;
    bool legacy_profile_enabled, legacy_profile_checked, legacy_profile_valid;
    uint32_t legacy_profile[9]; /* PLL encoding: bit 8 selects LSB-first 24-bit GPIO. */
    bool legacy_decoder_enabled;
    char *legacy_decoder_description;
    uint8_t legacy_sync[26];
    uint8_t legacy_paging[MSM5XXX_PAGING_MESSAGES][MSM5XXX_PAGING_MAX_BYTES];
    uint8_t legacy_paging_lengths[MSM5XXX_PAGING_MESSAGES];
    uint64_t legacy_epoch, legacy_clock_origin, legacy_roll, legacy_frame;
    uint16_t legacy_decoder_mode, legacy_decoder_words[14], legacy_combiner;
    unsigned legacy_decoder_cursor;
    QEMUTimer *legacy_decoder_timer, *legacy_roll_timer;
    MemoryRegion legacy_decoder_region, legacy_combiner_region;
    bool rex_irq_copied;
    bool rex_irq_sv130_overlay;
    uint32_t rex_irq_wrapper_rom, rex_irq_wrapper_size;
    uint32_t rex_irq_vector_rom;
    uint32_t rex_irq_status_address;
    uint32_t rex_irq_enable_address;
    uint32_t rex_irq_arm_address;
    uint16_t rex_irq_mask;
    uint32_t rex_irq_interval;

    uint32_t rex_irq_controller_size;
    uint8_t rex_irq_bank_count;
    uint32_t rex_irq_vector_target;
    uint32_t rex_irq_wrapper_address;
    uint32_t rex_irq_handler_slot;
    uint32_t rex_irq_handler_address;
    uint32_t rex_irq_handler_size;
    uint32_t rex_irq_callback_slot;
    uint32_t rex_irq_callback_address;
    MemoryRegion rex_irq_controller;
    MemoryRegion rex_irq_arm;
    uint8_t rex_irq_backing[MSM5XXX_POC_REX_C80_THREE_BANK_SIZE];
    uint8_t rex_irq_arm_backing;
    uint16_t rex_irq_pending[MSM5XXX_POC_REX_MAX_BANKS];
    bool rex_irq_armed;
    bool rex_irq_level;
    bool rex_irq_route_active;
    MSM5xxxPOCRexGateStatus rex_irq_gate_status;
    int64_t rex_irq_next;
    QEMUTimer *rex_irq_timer;
    uint64_t rex_irq_ticks;
    uint64_t rex_irq_assertions;
    uint64_t rex_irq_gate_attempts;
    uint64_t rex_irq_acks;
    bool eeprom_gpio_enabled;
    uint32_t eeprom_gpio_base;
    uint8_t eeprom_data_offset;
    uint8_t eeprom_data_mask;
    uint8_t eeprom_clock_offset;
    uint8_t eeprom_clock_mask;
    uint8_t eeprom_direction_offset;
    uint32_t eeprom_capacity;
    MemoryRegion eeprom_gpio;
    uint8_t eeprom_gpio_backing[MSM5XXX_POC_EEPROM_GPIO_SIZE];
    bitbang_i2c_interface eeprom_i2c;
    int eeprom_sda;
    bool boot_keysense_enabled, boot_keysense_realized, boot_keysense_rejected;
    uint32_t boot_keysense_pc[3], boot_keysense_phase, boot_keysense_reason;
    uint64_t boot_keysense_reads, boot_keysense_releases, boot_keysense_rejections;
    MemoryRegion boot_keysense_region;
    bool boot_contact_enabled, boot_contact_realized;
    uint32_t boot_contact_address, boot_contact_pc;
    unsigned boot_contact_mask, boot_contact_width;
    uint64_t boot_contact_reads, boot_contact_releases;
    MemoryRegion boot_contact_region;
    bool gpio_lcd_enabled, gpio_lcd_realized;
    uint64_t gpio_lcd_captures;
    MemoryRegion gpio_lcd_region;
    bool gpio728_raster_enabled;
    MSM5xxxGPIO728Raster gpio728_raster;
    MemoryRegion gpio728_raster_region;
    uint32_t spi_nv_source_geometry;
    bool spi_nv_geometry_ready;
    uint64_t spi_nv_geometry_mismatches;
    uint32_t spi_nv_geometry_reason;
    uint64_t spi_nv_write_ns;
    MSM5xxxSPINV spi_nv;
    MemoryRegion spi_nv_gpio;
    BlockBackend *spi_nv_blk;
    QEMUTimer *spi_nv_timer;
    bool spi_nv_qualified, spi_nv_revoked, spi_nv_realized;
    uint32_t spi_nv_route_reason, spi_nv_reject_pc, spi_nv_reject_address;
    unsigned spi_nv_reject_width;
    uint64_t spi_nv_reject_value;
    bool protected_nor_enabled, protected_nor_realized;
    uint32_t protected_nor_base, protected_nor_length, msm5xxx_protected_nor_sector;
    uint32_t protected_nor_ticks;
    int64_t protected_nor_clock;
    MSM5xxxProtectedNOR protected_nor;
    MemoryRegion protected_nor_region;
    MemoryRegion protected_nor_bank_region;
    uint32_t protected_nor_bank_base, protected_nor_bank_id;
    bool protected_nor_bank_identify;
    BlockBackend *protected_nor_blk;
    uint64_t protected_nor_persist_writes, protected_nor_persist_skips;
    bool protected_nor_source_enabled;
    uint32_t protected_nor_source[6], protected_nor_source_reason;
    uint64_t protected_nor_source_checks, protected_nor_source_rejections;
    struct MSM5xxxPOCBankRange *bank_ranges_head;
    struct MSM5xxxPOCBankRange *bank_ranges_tail;
    struct MSM5xxxPOCChipLayout *chip_layout;
    bool bank_uart_status_demo;
    bool dinor_part_enabled;

};
/* split-source-end: 7d991f73239cebbf */
/* split-source: f59cb72b52c07ddf */



enum {
    MA5R_TABLE, MA5R_CALLBACKS, MA5R_PIN, MA5R_DESCRIPTOR,
    MA5R_STATUS, MA5R_ENABLE, MA5R_MASK, MA5R_SHADOW, MA5R_PRIORITY,
    MA5R_GPIO_DISPATCH, MA5R_SOC_DISPATCH, MA5R_EXCEPTION_SLOT,
    MA5R_DIRECT, MA5R_DEFERRED, MA5R_INSTALLED, MA5R_SELECT,
    MA5R_OVERRIDE, MA5R_CONTEXT, MA5R_COUNT
};
/* split-source-end: f59cb72b52c07ddf */
/* split-source: 1d1cec5fa99887e9 */


enum {
    MA3G_PIN, MA3G_PARENT_INDEX, MA3G_TABLE, MA3G_CALLBACKS,
    MA3G_PARENT_TABLE, MA3G_GPIO_DISPATCH, MA3G_PARENT_DISPATCH,
    MA3G_CALLBACK, MA3G_PARENT_MASK, MA3G_STATUS, MA3G_ENABLE,
    MA3G_COUNT
};
/* split-source-end: 1d1cec5fa99887e9 */
/* split-source: b98a6228b4743ffb */


enum {
    MSM5XXX_SEARCH2_REJECT_WRITER = 1,
    MSM5XXX_SEARCH2_REJECT_QUEUE,
    MSM5XXX_SEARCH2_REJECT_PARAMETERS,
    MSM5XXX_SEARCH2_REJECT_COMPLETION,
    MSM5XXX_SEARCH2_REJECT_CONTROL,
};
/* split-source-end: b98a6228b4743ffb */
/* split-source: 8f4b756a79f98b12 */


typedef struct PmicPins {
    uint16_t output, input, direction, select_port;
    uint8_t width, data, clock, select;
} PmicPins;
/* split-source-end: 8f4b756a79f98b12 */
/* split-source: e84a19956d89fe48 */

enum { LEGACY_DSP_DATA = 6, LEGACY_DSP_SHARED = 12,
       LEGACY_DSP_CONTROL = 13, LEGACY_DSP_PROGRAM = 14 };
/* split-source-end: e84a19956d89fe48 */
/* split-source: 35ea2d60c9be7b79 */






typedef bool (*MSM5xxxPadPinReadFn)(void *opaque);
/* split-source-end: 35ea2d60c9be7b79 */
/* split-source: 430132db9a3ba4d6 */



typedef void (*MSM5xxxPadPinSyncFn)(void *opaque, uint64_t now_ns);
/* split-source-end: 430132db9a3ba4d6 */


/* split-source: 8d4476d64a4de786 */


uint64_t msm5xxx_poc_gpio_pad_merge(MSM5xxxPOCMachineState *s, hwaddr address,
                                    uint64_t value, unsigned size);
/* split-source-end: 8d4476d64a4de786 */


/* split-source: 5205d8afac20adc9 */


void msm5xxx_poc_gpio_pad_attach_pin(MSM5xxxPOCMachineState *s,
                                     uint32_t address, uint32_t mask,
                                     bool active_high,
                                     MSM5xxxPadPinSyncFn sync_fn,
                                     MSM5xxxPadPinReadFn read_fn,
                                     void *opaque, Error **errp);
/* split-source-end: 5205d8afac20adc9 */


/* Shared declarations. */
extern const hwaddr msm5xxx_poc_lcd_bases[MSM5XXX_POC_LCD_PORTS];
extern const TypeInfo msm5xxx_24lcxx_typeinfo;
uint64_t msm5xxx_poc_backing_read(const uint8_t *backing,
                                         hwaddr offset, unsigned size);
void msm5xxx_poc_backing_write(uint8_t *backing, hwaddr offset,
                                      uint64_t value, unsigned size);
bool msm5xxx_poc_lcd_stream_append(MSM5xxxPOCMachineState *s,
                                          uint8_t kind, uint8_t size,
                                          uint32_t address, uint32_t value,
                                          uint32_t auxiliary);
gboolean msm5xxx_poc_input_stream_flush(void *unused,
                                                GIOCondition condition,
                                                void *opaque);
void msm5xxx_poc_board_status_stream_write(MSM5xxxPOCMachineState *s,
                                                bool peer);
void msm5xxx_poc_audio_stream_status(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_audio_pcm_telemetry(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_lcd_trace_flush(void *opaque);
int msm5xxx_poc_host_input_can_read(void *opaque);
void msm5xxx_poc_host_input_read(void *opaque, const uint8_t *buf,
                                         int size);
void msm5xxx_poc_uart_console_reset(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_uart_console_ops;
char *msm5xxx_poc_get_uart_console(Object *obj, Error **errp);
void msm5xxx_poc_set_uart_console(Object *obj, const char *value,
                                        Error **errp);
char *msm5xxx_poc_get_uart_halfword_console(Object *obj, Error **errp);
void msm5xxx_poc_set_uart_halfword_console(Object *obj,
                                                 const char *value,
                                                 Error **errp);
char *msm5xxx_poc_get_uart_console_status(Object *obj, Error **errp);
bool msm5xxx_poc_watchdog_valid(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_watchdog_expire(void *opaque);
void msm5xxx_poc_watchdog_reset(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_watchdog_ops;
extern const MemoryRegionOps msm5xxx_poc_board_revision_ops;
void msm5xxx_poc_board_status_input_write(void *opaque, hwaddr offset,
                                                  uint64_t value,
                                                  unsigned size);
extern const MemoryRegionOps msm5xxx_poc_board_status_input_ops;
bool msm5xxx_poc_board_status_peer_eeprom_shared(MSM5xxxPOCMachineState *s);
extern const MemoryRegionOps msm5xxx_poc_board_status_peer_ops;
uint8_t msm5xxx_poc_ma2_fifo_flags(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_ma2_irq_update(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_ma3_gpio_irq_rex_profile_valid(
    bool c80, bool copied, uint32_t status, uint32_t enable, uint16_t mask,
    uint32_t vector, uint32_t wrapper, uint32_t handler_slot,
    uint32_t handler, uint32_t handler_size, uint32_t callback_slot,
    uint32_t callback, uint8_t banks);
void msm5xxx_poc_ma3_gpio_irq_update(MSM5xxxPOCMachineState *s);
uint64_t msm5xxx_poc_ma3_gpio_irq_read(MSM5xxxPOCMachineState *s,
                                               hwaddr offset, unsigned size);
void msm5xxx_poc_ma3_gpio_irq_write(MSM5xxxPOCMachineState *s,
                                            hwaddr offset, uint64_t value,
                                            unsigned size);
void msm5xxx_poc_ma5_irq_update(MSM5xxxPOCMachineState *s);
uint64_t msm5xxx_poc_ma5_irq_read(MSM5xxxPOCMachineState *s,
                                        hwaddr offset, unsigned size);
void msm5xxx_poc_ma5_irq_write(MSM5xxxPOCMachineState *s,
                                     hwaddr offset, uint64_t value, unsigned size);
extern const MemoryRegionOps msm5xxx_poc_ma5_trigger_ops;
extern const MemoryRegionOps msm5xxx_poc_gpio_accessory_ops;
extern const MemoryRegionOps msm5xxx_poc_board_status_halfword_ops;
uint64_t msm5xxx_poc_halfword_backing_read(MSM5xxxPOCMachineState *s,
                                                 hwaddr offset, unsigned size);
uint32_t msm5xxx_poc_matrix_wire_registers(uint32_t port0,
                                                   uint32_t port1);
void msm5xxx_poc_matrix_wire_complete_rows(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_matrix_wire_third_port_valid(
    const MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_matrix_wire_board_shared(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_matrix_wire_registers_valid(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_matrix_wire_sense(MSM5xxxPOCMachineState *s,
                                   uint16_t backing, uint16_t *result);
extern const MemoryRegionOps msm5xxx_poc_matrix_halfword_ops;
extern const MemoryRegionOps msm5xxx_poc_matrix_encoded_row_ops;
bool msm5xxx_poc_matrix_gpio_conflict(MSM5xxxPOCMachineState *s);
uint64_t msm5xxx_poc_matrix_gpio_read(void *opaque, hwaddr offset,
                                            unsigned size);
extern const MemoryRegionOps msm5xxx_poc_matrix_input_ops;
bool msm5xxx_poc_matrix_external_word_address(uint32_t address);
extern const MemoryRegionOps msm5xxx_poc_matrix_external_ops;
void msm5xxx_poc_audio_backend_callback(void *opaque, int available);
void msm5xxx_poc_audio_pcm_cancel_watch(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_audio_verification_flush(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_ma_hw_translation_log(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_ma2_audio_tick(void *opaque);
bool msm5xxx_poc_ma5_pcm_emit(void *opaque, uint64_t first_frame,
                                     const int16_t *stereo, size_t frames);
void msm5xxx_poc_ma5_audio_tick(void *opaque);
void msm5xxx_poc_ma3_audio_tick(void *opaque);
MemTxResult msm5xxx_poc_audio_opaque_read(
    void *opaque, hwaddr offset, uint64_t *value, unsigned size,
    MemTxAttrs attrs);
MemTxResult msm5xxx_poc_audio_opaque_write(
    void *opaque, hwaddr offset, uint64_t value, unsigned size,
    MemTxAttrs attrs);
extern const MemoryRegionOps msm5xxx_poc_audio_opaque_ops;
extern const MemoryRegionOps msm5xxx_poc_audio_ram_overlap_ops;
bool msm5xxx_poc_audio_write_owned(MSM5xxxPOCMachineState *s,
                                          hwaddr offset, uint64_t value,
                                          unsigned size);
bool msm5xxx_poc_audio_read_owned(MSM5xxxPOCMachineState *s,
                                         hwaddr offset, unsigned size,
                                         uint64_t *value);
extern const MemoryRegionOps msm5xxx_poc_ma2_window_ops;
bool msm5xxx_poc_arm_b_target(uint32_t word, uint32_t address,
                                    uint32_t *target);
uint32_t msm5xxx_poc_guest_u32(hwaddr address);

/* Shared declarations. */
extern const hwaddr msm5xxx_poc_lcd_bases[MSM5XXX_POC_LCD_PORTS];
extern const TypeInfo msm5xxx_24lcxx_typeinfo;
uint64_t msm5xxx_poc_backing_read(const uint8_t *backing,
                                         hwaddr offset, unsigned size);
void msm5xxx_poc_backing_write(uint8_t *backing, hwaddr offset,
                                      uint64_t value, unsigned size);
bool msm5xxx_poc_lcd_stream_append(MSM5xxxPOCMachineState *s,
                                          uint8_t kind, uint8_t size,
                                          uint32_t address, uint32_t value,
                                          uint32_t auxiliary);
gboolean msm5xxx_poc_input_stream_flush(void *unused,
                                                GIOCondition condition,
                                                void *opaque);
void msm5xxx_poc_board_status_stream_write(MSM5xxxPOCMachineState *s,
                                                bool peer);
void msm5xxx_poc_audio_stream_status(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_audio_pcm_telemetry(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_lcd_trace_flush(void *opaque);
int msm5xxx_poc_host_input_can_read(void *opaque);
void msm5xxx_poc_host_input_read(void *opaque, const uint8_t *buf,
                                         int size);
void msm5xxx_poc_uart_console_reset(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_uart_console_ops;
char *msm5xxx_poc_get_uart_console(Object *obj, Error **errp);
void msm5xxx_poc_set_uart_console(Object *obj, const char *value,
                                        Error **errp);
char *msm5xxx_poc_get_uart_halfword_console(Object *obj, Error **errp);
void msm5xxx_poc_set_uart_halfword_console(Object *obj,
                                                 const char *value,
                                                 Error **errp);
char *msm5xxx_poc_get_uart_console_status(Object *obj, Error **errp);
bool msm5xxx_poc_watchdog_valid(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_watchdog_expire(void *opaque);
void msm5xxx_poc_watchdog_reset(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_watchdog_ops;
extern const MemoryRegionOps msm5xxx_poc_board_revision_ops;
void msm5xxx_poc_board_status_input_write(void *opaque, hwaddr offset,
                                                  uint64_t value,
                                                  unsigned size);
extern const MemoryRegionOps msm5xxx_poc_board_status_input_ops;
bool msm5xxx_poc_board_status_peer_eeprom_shared(MSM5xxxPOCMachineState *s);
extern const MemoryRegionOps msm5xxx_poc_board_status_peer_ops;
uint8_t msm5xxx_poc_ma2_fifo_flags(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_ma2_irq_update(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_ma3_gpio_irq_rex_profile_valid(
    bool c80, bool copied, uint32_t status, uint32_t enable, uint16_t mask,
    uint32_t vector, uint32_t wrapper, uint32_t handler_slot,
    uint32_t handler, uint32_t handler_size, uint32_t callback_slot,
    uint32_t callback, uint8_t banks);
void msm5xxx_poc_ma3_gpio_irq_update(MSM5xxxPOCMachineState *s);
uint64_t msm5xxx_poc_ma3_gpio_irq_read(MSM5xxxPOCMachineState *s,
                                               hwaddr offset, unsigned size);
void msm5xxx_poc_ma3_gpio_irq_write(MSM5xxxPOCMachineState *s,
                                            hwaddr offset, uint64_t value,
                                            unsigned size);
void msm5xxx_poc_ma5_irq_update(MSM5xxxPOCMachineState *s);
uint64_t msm5xxx_poc_ma5_irq_read(MSM5xxxPOCMachineState *s,
                                        hwaddr offset, unsigned size);
void msm5xxx_poc_ma5_irq_write(MSM5xxxPOCMachineState *s,
                                     hwaddr offset, uint64_t value, unsigned size);
extern const MemoryRegionOps msm5xxx_poc_ma5_trigger_ops;
extern const MemoryRegionOps msm5xxx_poc_gpio_accessory_ops;
extern const MemoryRegionOps msm5xxx_poc_board_status_halfword_ops;
uint64_t msm5xxx_poc_halfword_backing_read(MSM5xxxPOCMachineState *s,
                                                 hwaddr offset, unsigned size);
uint32_t msm5xxx_poc_matrix_wire_registers(uint32_t port0,
                                                   uint32_t port1);
void msm5xxx_poc_matrix_wire_complete_rows(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_matrix_wire_third_port_valid(
    const MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_matrix_wire_board_shared(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_matrix_wire_registers_valid(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_matrix_wire_sense(MSM5xxxPOCMachineState *s,
                                   uint16_t backing, uint16_t *result);
extern const MemoryRegionOps msm5xxx_poc_matrix_halfword_ops;
extern const MemoryRegionOps msm5xxx_poc_matrix_encoded_row_ops;
bool msm5xxx_poc_matrix_gpio_conflict(MSM5xxxPOCMachineState *s);
uint64_t msm5xxx_poc_matrix_gpio_read(void *opaque, hwaddr offset,
                                            unsigned size);
extern const MemoryRegionOps msm5xxx_poc_matrix_input_ops;
bool msm5xxx_poc_matrix_external_word_address(uint32_t address);
extern const MemoryRegionOps msm5xxx_poc_matrix_external_ops;
void msm5xxx_poc_audio_backend_callback(void *opaque, int available);
void msm5xxx_poc_audio_pcm_cancel_watch(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_audio_verification_flush(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_ma_hw_translation_log(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_ma2_audio_tick(void *opaque);
bool msm5xxx_poc_ma5_pcm_emit(void *opaque, uint64_t first_frame,
                                     const int16_t *stereo, size_t frames);
void msm5xxx_poc_ma5_audio_tick(void *opaque);
void msm5xxx_poc_ma3_audio_tick(void *opaque);
MemTxResult msm5xxx_poc_audio_opaque_read(
    void *opaque, hwaddr offset, uint64_t *value, unsigned size,
    MemTxAttrs attrs);
MemTxResult msm5xxx_poc_audio_opaque_write(
    void *opaque, hwaddr offset, uint64_t value, unsigned size,
    MemTxAttrs attrs);
extern const MemoryRegionOps msm5xxx_poc_audio_opaque_ops;
extern const MemoryRegionOps msm5xxx_poc_audio_ram_overlap_ops;
bool msm5xxx_poc_audio_write_owned(MSM5xxxPOCMachineState *s,
                                          hwaddr offset, uint64_t value,
                                          unsigned size);
bool msm5xxx_poc_audio_read_owned(MSM5xxxPOCMachineState *s,
                                         hwaddr offset, unsigned size,
                                         uint64_t *value);
extern const MemoryRegionOps msm5xxx_poc_ma2_window_ops;
bool msm5xxx_poc_arm_b_target(uint32_t word, uint32_t address,
                                    uint32_t *target);
uint32_t msm5xxx_poc_guest_u32(hwaddr address);/* split-source: cf1e4094d641b44d */

void msm5xxx_poc_rex_irq_update(MSM5xxxPOCMachineState *s);
/* split-source-end: cf1e4094d641b44d */

void msm5xxx_poc_rex_irq_schedule(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_rex_irq_tick(void *opaque);
uint16_t msm5xxx_poc_fold_gpio_ack(uint16_t backing, uint16_t value);
extern const MemoryRegionOps msm5xxx_poc_sv130_arm_ops;
extern const MemoryRegionOps msm5xxx_poc_rex_copied_arm_ops;
extern const MemoryRegionOps msm5xxx_poc_rex_irq_ops;
extern const MemoryRegionOps msm5xxx_poc_rex_irq_arm_ops;
void msm5xxx_poc_eeprom_gpio_update(MSM5xxxPOCMachineState *s);
uint64_t msm5xxx_poc_eeprom_gpio_read(void *opaque, hwaddr offset,
                                             unsigned size);
void msm5xxx_poc_eeprom_gpio_write(void *opaque, hwaddr offset,
                                          uint64_t value, unsigned size);
extern const MemoryRegionOps msm5xxx_poc_eeprom_gpio_ops;
void msm5xxx_poc_legacy_search_complete(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_legacy_search_ops;
extern const MemoryRegionOps msm5xxx_poc_legacy_pn_ops;
extern const MemoryRegionOps msm5xxx_poc_legacy_finger_ops;
extern const MemoryRegionOps msm5xxx_poc_legacy_finger_status_ops;
bool msm5xxx_poc_radio_irq_gate(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_search2_complete(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_search2_ops;
bool msm5xxx_poc_thumb_literal(MSM5xxxPOCMachineState *s,
                                       uint32_t pc, unsigned reg, uint32_t value);
void msm5xxx_poc_search1_complete(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_search1_ops;
extern const MemoryRegionOps msm5xxx_poc_fingers_ops;
extern const MemoryRegionOps msm5xxx_poc_finger_status_ops;
bool msm5xxx_poc_decoder_bl(MSM5xxxPOCMachineState *s,
                                   uint32_t pc, uint32_t *target);
bool msm5xxx_poc_decoder_sync_gate(MSM5xxxPOCMachineState *s,
                                         uint32_t *roll_mask);
void msm5xxx_poc_traffic_service_clear(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_traffic_service_addresses(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_access_response_layout(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_tx_init_cancel(MSM5xxxPOCMachineState *s);
extern const MemoryRegionOps msm5xxx_poc_tx_fifo_ops;
void msm5xxx_poc_tx_init_fire(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_tone_ops;
void msm5xxx_poc_tone_tick(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_combiner_position_ops;
void msm5xxx_poc_decoder_register_access_record(MSM5xxxPOCMachineState *s,
                                                hwaddr address, unsigned size,
                                                bool write);
extern const MemoryRegionOps msm5xxx_poc_decoder_register_ops;
void msm5xxx_poc_decoder_init_complete(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_decoder_init_ops;
bool msm5xxx_poc_legacy_low24_gate(MSM5xxxPOCMachineState *s,
                                          uint32_t entry, uint32_t *descriptor);
bool msm5xxx_poc_legacy_fifo_copy_gate(MSM5xxxPOCMachineState *s,
                                            uint32_t entry);
void msm5xxx_poc_rex_irq_schedule(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_rex_irq_tick(void *opaque);
uint16_t msm5xxx_poc_fold_gpio_ack(uint16_t backing, uint16_t value);
extern const MemoryRegionOps msm5xxx_poc_sv130_arm_ops;
extern const MemoryRegionOps msm5xxx_poc_rex_copied_arm_ops;
extern const MemoryRegionOps msm5xxx_poc_rex_irq_ops;
extern const MemoryRegionOps msm5xxx_poc_rex_irq_arm_ops;
void msm5xxx_poc_eeprom_gpio_update(MSM5xxxPOCMachineState *s);
uint64_t msm5xxx_poc_eeprom_gpio_read(void *opaque, hwaddr offset,
                                             unsigned size);
void msm5xxx_poc_eeprom_gpio_write(void *opaque, hwaddr offset,
                                          uint64_t value, unsigned size);
extern const MemoryRegionOps msm5xxx_poc_eeprom_gpio_ops;
void msm5xxx_poc_legacy_search_complete(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_legacy_search_ops;
extern const MemoryRegionOps msm5xxx_poc_legacy_pn_ops;
extern const MemoryRegionOps msm5xxx_poc_legacy_finger_ops;
extern const MemoryRegionOps msm5xxx_poc_legacy_finger_status_ops;
bool msm5xxx_poc_radio_irq_gate(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_search2_complete(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_search2_ops;
bool msm5xxx_poc_thumb_literal(MSM5xxxPOCMachineState *s,
                                       uint32_t pc, unsigned reg, uint32_t value);
void msm5xxx_poc_search1_complete(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_search1_ops;
extern const MemoryRegionOps msm5xxx_poc_fingers_ops;
extern const MemoryRegionOps msm5xxx_poc_finger_status_ops;
bool msm5xxx_poc_decoder_bl(MSM5xxxPOCMachineState *s,
                                   uint32_t pc, uint32_t *target);
bool msm5xxx_poc_decoder_sync_gate(MSM5xxxPOCMachineState *s,
                                         uint32_t *roll_mask);
void msm5xxx_poc_traffic_service_clear(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_traffic_service_addresses(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_access_response_layout(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_tx_init_cancel(MSM5xxxPOCMachineState *s);
extern const MemoryRegionOps msm5xxx_poc_tx_fifo_ops;
void msm5xxx_poc_tx_init_fire(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_tone_ops;
void msm5xxx_poc_tone_tick(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_combiner_position_ops;
void msm5xxx_poc_decoder_register_access_record(MSM5xxxPOCMachineState *s,
                                                hwaddr address, unsigned size,
                                                bool write);
extern const MemoryRegionOps msm5xxx_poc_decoder_register_ops;
void msm5xxx_poc_decoder_init_complete(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_decoder_init_ops;
bool msm5xxx_poc_legacy_low24_gate(MSM5xxxPOCMachineState *s,
                                          uint32_t entry, uint32_t *descriptor);
bool msm5xxx_poc_legacy_fifo_copy_gate(MSM5xxxPOCMachineState *s,
                                            uint32_t entry);/* split-source: 6b430b88c6fb2dd0 */

bool msm5xxx_poc_legacy_gate(MSM5xxxPOCMachineState *s);
/* split-source-end: 6b430b88c6fb2dd0 */

extern const MemoryRegionOps msm5xxx_poc_legacy_rf_ops;
void msm5xxx_poc_legacy_rf_low_edge(MSM5xxxPOCMachineState *s,
                                         uint16_t old, uint16_t value);
void msm5xxx_poc_legacy_decoder_tick(void *opaque);
void msm5xxx_poc_legacy_roll_tick(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_legacy_decoder_ops;
extern const MemoryRegionOps msm5xxx_poc_legacy_combiner_ops;
extern const MemoryRegionOps msm5xxx_poc_sbi_ops;
extern const MemoryRegionOps msm5xxx_poc_page_nor_ops;
void msm5xxx_poc_page_nor_reset(void *opaque);
void msm5xxx_poc_sbi_a00_reset(void *opaque);
uint64_t msm5xxx_poc_sbi_a80_read(void *opaque, hwaddr offset,
                                        unsigned size);
void msm5xxx_poc_sbi_a80_write(void *opaque, hwaddr offset,
                                     uint64_t value, unsigned size);
extern const MemoryRegionOps msm5xxx_poc_sbi_a00_ops;
extern const MemoryRegionOps msm5xxx_poc_sbi_a80_ops;
extern const MemoryRegionOps msm5xxx_poc_dc0_ops;
void msm5xxx_poc_lcd_trace_write(MSM5xxxPOCMachineState *s,
                                        hwaddr address, uint64_t value,
                                        unsigned size);
void msm5xxx_poc_raw_nand_controller_reset(
    MSM5xxxPOCMachineState *s);
uint64_t msm5xxx_poc_raw_nand_ready_read(
    void *opaque, hwaddr offset, unsigned size);
void msm5xxx_poc_raw_nand_ready_write(
    void *opaque, hwaddr offset, uint64_t value, unsigned size);
extern const MemoryRegionOps msm5xxx_poc_raw_nand_ready_gpio_ops;
const MemoryRegionOps *msm5xxx_poc_raw_nand_ready_ops_for(
    const MSM5xxxPOCMachineState *s);
extern const MemoryRegionOps msm5xxx_poc_raw_nand_command_ops;
extern const MemoryRegionOps msm5xxx_poc_raw_nand_address_ops;
extern const MemoryRegionOps msm5xxx_poc_raw_nand_data_ops;
bool msm5xxx_poc_audio_packet_read(MSM5xxxPOCMachineState *s,
                                         hwaddr address, unsigned size,
                                         uint64_t *value);
bool msm5xxx_poc_audio_packet_write(MSM5xxxPOCMachineState *s,
                                          hwaddr address, uint64_t value,
                                          unsigned size);
extern const MemoryRegionOps msm5xxx_poc_audio_packet_ops;
extern const MemoryRegionOps msm5xxx_poc_lcd029_ops;
char *msm5xxx_poc_get_lcd029(Object *obj, Error **errp);
void msm5xxx_poc_set_lcd029(Object *obj, const char *value, Error **errp);
extern const MemoryRegionOps msm5xxx_poc_lcd_aperture_ops;
int msm5xxx_poc_ma5_shared_lcd_port(const MSM5xxxPOCMachineState *s);
extern const MemoryRegionOps msm5xxx_poc_ma5_shared_lcd_ops;
bool msm5xxx_poc_intel_adjacent_valid(const MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_sharp_boot_block(const MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_sharp_primary_valid(const MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_amd_mapping_valid(const MSM5xxxPOCMachineState *s,
                                         uint64_t ram_size);
bool msm5xxx_poc_direct_lcd_audio_conflict(const MSM5xxxPOCMachineState *s);
void msm5xxx_poc_direct_lcd_reset(MSM5xxxPOCMachineState *s);
extern const MemoryRegionOps msm5xxx_poc_direct_lcd_ops;
extern const MemoryRegionOps msm5xxx_poc_direct_lcd_control_ops;
extern const MemoryRegionOps msm5xxx_poc_lcd_ops;
uint64_t msm5xxx_poc_read(void *opaque, hwaddr offset, unsigned size);
void msm5xxx_poc_write(void *opaque, hwaddr offset,
                              uint64_t value, unsigned size);
void msm5xxx_poc_audio_reset(void *opaque);
void msm5xxx_poc_small_nand_poison(MSM5xxxPOCMachineState *s,
                                          const char *operation);
bool msm5xxx_poc_small_nand_sync(MSM5xxxPOCMachineState *s,
                                       uint64_t now);
void msm5xxx_poc_small_nand_arm(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_small_nand_reset(void *opaque);
void msm5xxx_poc_small_nand_init(MachineState *machine,
                                       MSM5xxxPOCMachineState *s, Error **errp);
void msm5xxx_poc_companion_init(MachineState *machine,
                                       MSM5xxxPOCMachineState *s, Error **errp);
char *msm5xxx_poc_get_companion_link(Object *obj, Error **errp);
void msm5xxx_poc_set_companion_link(Object *obj, const char *value,
                                           Error **errp);
char *msm5xxx_poc_get_small_nand_state(Object *obj, Error **errp);
char *msm5xxx_poc_get_small_nand(Object *obj, Error **errp);
void msm5xxx_poc_set_small_nand(Object *obj, const char *value,
                                       Error **errp);
char *msm5xxx_poc_get_nand_part(Object *obj, Error **errp);
void msm5xxx_poc_set_nand_part(Object *obj, const char *value, Error **errp);
bool msm5xxx_poc_boot_storage_guest(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_boot_storage_hex(const char *value, uint32_t *out,
                                         unsigned count);
void msm5xxx_poc_boot_keysense_reset(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_boot_keysense_init(MachineState *machine,
                                          MSM5xxxPOCMachineState *s,
                                          Error **errp);
void msm5xxx_poc_boot_contact_init(MachineState *machine,
                                         MSM5xxxPOCMachineState *s,
                                         Error **errp);
char *msm5xxx_poc_get_boot_contact(Object *obj, Error **errp);
void msm5xxx_poc_set_boot_contact(Object *obj, const char *value,
                                        Error **errp);
char *msm5xxx_poc_get_boot_contact_state(Object *obj, Error **errp);
void msm5xxx_poc_gpio_lcd_init(MachineState *machine,
                                      MSM5xxxPOCMachineState *s, Error **errp);
char *msm5xxx_poc_get_gpio_lcd(Object *obj, Error **errp);
void msm5xxx_poc_set_gpio_lcd(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_gpio_lcd_state(Object *obj, Error **errp);
bool msm5xxx_poc_get_gpio728_raster(Object *obj, Error **errp);
void msm5xxx_poc_set_gpio728_raster(Object *obj, bool value, Error **errp);
void msm5xxx_poc_gpio728_raster_init(MachineState *machine,
                                           MSM5xxxPOCMachineState *s);
char *msm5xxx_poc_get_boot_keysense_release(Object *obj, Error **errp);
void msm5xxx_poc_set_boot_keysense_release(Object *obj, const char *value,
                                                 Error **errp);
char *msm5xxx_poc_get_boot_keysense_state(Object *obj, Error **errp);
char *msm5xxx_poc_get_spi_nv_source_geometry(Object *obj, Error **errp);
void msm5xxx_poc_set_spi_nv_source_geometry(Object *obj, const char *value,
                                                  Error **errp);
void msm5xxx_poc_spi_nv_sync(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_spi_nv_reset(void *opaque);
void msm5xxx_poc_spi_nv_init(MachineState *machine,
                                   MSM5xxxPOCMachineState *s, Error **errp);
char *msm5xxx_poc_get_spi_nv_write_ns(Object *obj, Error **errp);
void msm5xxx_poc_set_spi_nv_write_ns(Object *obj, const char *value,
                                          Error **errp);
char *msm5xxx_poc_get_spi_nv_state(Object *obj, Error **errp);
void msm5xxx_poc_protected_reset(void *opaque);
char *msm5xxx_poc_get_protected(Object *obj, Error **errp);
char *msm5xxx_poc_get_protected_stats(Object *obj, Error **errp);
void msm5xxx_poc_set_protected(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_protected_source(Object *obj, Error **errp);
void msm5xxx_poc_set_protected_source(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_protected_bank(Object *obj, Error **errp);
void msm5xxx_poc_set_protected_bank(Object *obj, const char *value,
                                           Error **errp);
void msm5xxx_poc_protected_realize(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_ram_reserved_valid(MSM5xxxPOCMachineState *s);
char *msm5xxx_poc_get_whole_primary_x16(Object *obj, Error **errp);
void msm5xxx_poc_set_whole_primary_x16(Object *obj, const char *value,
                                             Error **errp);
bool msm5xxx_poc_configure_whole_primary(MSM5xxxPOCMachineState *s,
                                               Error **errp);
bool msm5xxx_poc_external_uart_configuration_valid(
    MSM5xxxPOCMachineState *s);
extern const MemoryRegionOps msm5xxx_poc_external_uart_ops;
extern const MemoryRegionOps msm5xxx_poc_indexed_18_ops;
void msm5xxx_poc_indexed_18_reset(void *opaque);
void msm5xxx_poc_external_lcd_18_window_reset(void *opaque);
void msm5xxx_poc_external_lcd_register_reset(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_external_lcd_18_window_ops;
extern const MemoryRegionOps msm5xxx_poc_external_lcd_ops;
uint64_t msm5xxx_poc_gpio_input_merge(MSM5xxxPOCMachineState *s,
                                              hwaddr address, uint64_t value,
                                              unsigned size);
void msm5xxx_poc_gpio_pmic_serial_reset(void *opaque);
void msm5xxx_poc_pmic_control_init(MachineState *machine,
                                         MSM5xxxPOCMachineState *s);
char *msm5xxx_poc_get_pmic_control(Object *obj, Error **errp);
void msm5xxx_poc_set_pmic_control(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_pmic_control_state(Object *obj, Error **errp);
uint64_t msm5xxx_poc_gpio_bank_read(void *opaque, hwaddr offset,
                                           unsigned size);
void msm5xxx_poc_gpio_bank_write(void *opaque, hwaddr offset,
                                        uint64_t value, unsigned size);
extern const MemoryRegionOps msm5xxx_poc_gpio_bank_ops;
extern const MemoryRegionOps msm5xxx_poc_experimental_status_ops;
void msm5xxx_poc_boot_events_irq(MSM5xxxPOCMachineState *s);
uint64_t msm5xxx_poc_boot_rex_ticks(void);
void msm5xxx_poc_boot_rex_expired(void *opaque);
void msm5xxx_poc_boot_rex_schedule(MSM5xxxPOCMachineState *s,
                                          uint32_t value);
void msm5xxx_poc_boot_legacy_reset(void *opaque);
void msm5xxx_poc_boot_legacy_init(MachineState *machine,
                                         MSM5xxxPOCMachineState *s);
void msm5xxx_poc_boot_legacy_map_reset(void *opaque);
void msm5xxx_poc_boot_legacy_map_init(MachineState *machine,
                                             MSM5xxxPOCMachineState *s);
void msm5xxx_poc_dsp_port_legacy_write(
    MSM5xxxPOCMachineState *s, unsigned index, hwaddr offset,
    uint64_t value, unsigned size);
bool msm5xxx_poc_dsp_port_enabled(const MSM5xxxPOCMachineState *s);
uint32_t msm5xxx_poc_dsp_port_irq_mask(const MSM5xxxPOCMachineState *s);
uint32_t msm5xxx_poc_dsp_port_pending(const MSM5xxxPOCMachineState *s);
void msm5xxx_poc_dsp_port_ack(MSM5xxxPOCMachineState *s, uint32_t bits);
extern const MemoryRegionOps msm5xxx_poc_boot_events_ops;
extern const MemoryRegionOps msm5xxx_poc_boot_presence_ops;
extern const MemoryRegionOps msm5xxx_poc_boot_lcd_ops;
extern const MemoryRegionOps msm5xxx_poc_boot_video_ops;
void msm5xxx_poc_boot_nand_reset(void *opaque);
char *msm5xxx_poc_get_boot_control_windows(Object *obj, Error **errp);
void msm5xxx_poc_set_boot_control_windows(Object *obj, const char *value,
                                          Error **errp);
char *msm5xxx_poc_get_a80_timer_stats(Object *obj, Error **errp);
extern const MemoryRegionOps msm5xxx_poc_boot_keys_ops;
void msm5xxx_poc_boot_control_init(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_boot_nand_init(MachineState *machine,
                                       MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_external_lcd_18_data_configuration_valid(
    MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_matrix_wires_conflict(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_matrix_wire_board_status_descriptor_valid(
    MSM5xxxPOCMachineState *s, uint64_t ram_start, uint64_t ram_end);
bool msm5xxx_poc_matrix_encoded_conflict(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_init(MachineState *machine);
uint32_t msm5xxx_poc_upper_nor_base(const MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_get_sbi(Object *obj, Error **errp);
bool msm5xxx_poc_get_audio_pcm(Object *obj, Error **errp);
bool msm5xxx_poc_get_tone(Object *obj, Error **errp);
void msm5xxx_poc_set_tone(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_tone_log(Object *obj, Error **errp);
void msm5xxx_poc_set_tone_log(Object *obj, bool value, Error **errp);
void msm5xxx_poc_set_audio_pcm(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_ma5_pcm_output(Object *obj, Error **errp);
void msm5xxx_poc_set_ma5_pcm_output(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_audio_readback(Object *obj, Error **errp);
void msm5xxx_poc_set_audio_readback(Object *obj, bool value, Error **errp);
char *msm5xxx_poc_get_ma5_byte_ns(Object *obj, Error **errp);
void msm5xxx_poc_set_ma5_byte_ns(Object *obj, const char *value,
                                       Error **errp);
char *msm5xxx_poc_get_ma5_clki_hz(Object *obj, Error **errp);
void msm5xxx_poc_set_ma5_clki_hz(Object *obj, const char *value,
                                      Error **errp);
char *msm5xxx_poc_get_ma5_target_rate_hz(Object *obj, Error **errp);
void msm5xxx_poc_set_ma5_target_rate_hz(Object *obj, const char *value,
                                               Error **errp);
char *msm5xxx_poc_get_ma5_irq_route(Object *obj, Error **errp);
void msm5xxx_poc_set_ma5_irq_route(Object *obj, const char *value,
                                         Error **errp);
char *msm5xxx_poc_get_ma3_gpio_irq(Object *obj, Error **errp);
void msm5xxx_poc_set_ma3_gpio_irq(Object *obj, const char *value,
                                          Error **errp);
void msm5xxx_poc_set_audio_packet_sequence(Object *obj, bool value,
                                                Error **errp);
bool msm5xxx_poc_get_audio_packet_clear_pulse(Object *obj, Error **errp);
void msm5xxx_poc_set_audio_packet_clear_pulse(Object *obj, bool value,
                                                   Error **errp);
bool msm5xxx_poc_get_sbi_a00(Object *obj, Error **errp);
void msm5xxx_poc_set_sbi_a00(Object *obj, bool value, Error **errp);
void msm5xxx_poc_set_sbi(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_direct_lcd(Object *obj, Error **errp);
void msm5xxx_poc_set_direct_lcd(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_upper_x8_nor(Object *obj, Error **errp);
void msm5xxx_poc_set_upper_x8_nor(Object *obj, bool value,
                                         Error **errp);
char *msm5xxx_poc_get_upper_nor_base(Object *obj, Error **errp);
void msm5xxx_poc_set_upper_nor_base(Object *obj, const char *value,
                                           Error **errp);
bool msm5xxx_poc_get_upper_x16_nor(Object *obj, Error **errp);
void msm5xxx_poc_set_upper_x16_nor(Object *obj, bool value,
                                          Error **errp);
bool msm5xxx_poc_get_display_native(Object *obj, Error **errp);
void msm5xxx_poc_set_display_native(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_lcd_trace(Object *obj, Error **errp);
void msm5xxx_poc_set_lcd_trace(Object *obj, bool value, Error **errp);
char *msm5xxx_poc_get_lcd_trace_chardev(Object *obj, Error **errp);
void msm5xxx_poc_set_lcd_trace_chardev(Object *obj, const char *value,
                                               Error **errp);
char *msm5xxx_poc_get_input_chardev(Object *obj, Error **errp);
void msm5xxx_poc_set_input_chardev(Object *obj, const char *value,
                                           Error **errp);
char *msm5xxx_poc_get_audio_stream_chardev(Object *obj, Error **errp);
void msm5xxx_poc_set_audio_stream_chardev(Object *obj,
                                                  const char *value,
                                                  Error **errp);
char *msm5xxx_poc_get_fujitsu_x16_nor(Object *obj, Error **errp);
char *msm5xxx_poc_get_primary_x16_nor(Object *obj, Error **errp);
char *msm5xxx_poc_get_record_x16_nor(Object *obj, Error **errp);
char *msm5xxx_poc_get_intel_x16_nor(Object *obj, Error **errp);
char *msm5xxx_poc_get_amd_x16_nor(Object *obj, Error **errp);
char *msm5xxx_poc_get_mapped_primary_x16_nor(Object *obj,
                                                     Error **errp);
char *msm5xxx_poc_get_matrix_input(Object *obj, Error **errp);
char *msm5xxx_poc_get_board_status_input(Object *obj, Error **errp);
char *msm5xxx_poc_get_board_status_peer(Object *obj, Error **errp);
void msm5xxx_poc_set_board_status_peer(Object *obj, const char *value,
                                             Error **errp);
char *msm5xxx_poc_get_board_revision(Object *obj, Error **errp);
void msm5xxx_poc_set_board_revision(Object *obj, const char *value,
                                            Error **errp);
void msm5xxx_poc_set_board_status_input(Object *obj, const char *value,
                                                Error **errp);
char *msm5xxx_poc_get_board_status_descriptor(Object *obj, Error **errp);
void msm5xxx_poc_set_board_status_descriptor(Object *obj,
                                                      const char *value,
                                                      Error **errp);
char *msm5xxx_poc_get_audio_aperture(Object *obj, Error **errp);
void msm5xxx_poc_set_audio_aperture(Object *obj, const char *value,
                                            Error **errp);
char *msm5xxx_poc_get_audio_irq_route(Object *obj, Error **errp);
void msm5xxx_poc_set_audio_irq_route(Object *obj, const char *value,
                                            Error **errp);
void msm5xxx_poc_set_matrix_input(Object *obj, const char *value,
                                          Error **errp);
char *msm5xxx_poc_get_matrix_halfword(Object *obj, Error **errp);
char *msm5xxx_poc_get_matrix_halfword_wires(Object *obj, Error **errp);
char *msm5xxx_poc_get_matrix_halfword_five_wires(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_halfword(Object *obj, const char *value,
                                             Error **errp);
char *msm5xxx_poc_get_matrix_third_port(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_third_port(Object *obj, const char *value,
                                              Error **errp);
char *msm5xxx_poc_get_matrix_key_irq(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_key_irq(Object *obj, const char *value,
                                           Error **errp);
char *msm5xxx_poc_get_matrix_halfword_wire_registers(Object *obj,
                                                         Error **errp);
void msm5xxx_poc_set_matrix_halfword_wire_registers(Object *obj,
    const char *value, Error **errp);
void msm5xxx_poc_set_matrix_halfword_wires(Object *obj,
    const char *value, Error **errp);
void msm5xxx_poc_set_matrix_halfword_five_wires(Object *obj,
    const char *value, Error **errp);
char *msm5xxx_poc_get_matrix_encoded_ports(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_encoded_ports(Object *obj,
                                                  const char *value,
                                                  Error **errp);
char *msm5xxx_poc_get_matrix_contact_input(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_contact_input(Object *obj,
                                                       const char *value,
                                                       Error **errp);
char *msm5xxx_poc_get_matrix_external_wires(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_external_wires(Object *obj,
                                                  const char *value,
                                                  Error **errp);
char *msm5xxx_poc_get_matrix_gpio(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_gpio(Object *obj, const char *value,
                                       Error **errp);
char *msm5xxx_poc_get_matrix_gpio_five_senses(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_gpio_five_senses(Object *obj, const char *value,
                                             Error **errp);
void msm5xxx_poc_set_fujitsu_x16_nor(Object *obj, const char *value,
                                             Error **errp);
void msm5xxx_poc_set_primary_x16_nor(Object *obj, const char *value,
                                             Error **errp);
void msm5xxx_poc_set_record_x16_nor(Object *obj, const char *value,
                                            Error **errp);
void msm5xxx_poc_set_intel_x16_nor(Object *obj, const char *value,
                                           Error **errp);
char *msm5xxx_poc_get_intel_adjacent_nv(Object *obj, Error **errp);
void msm5xxx_poc_set_intel_adjacent_nv(Object *obj, const char *value,
                                             Error **errp);
char *msm5xxx_poc_get_intel_adjacent_nv16(Object *obj, Error **errp);
void msm5xxx_poc_set_intel_adjacent_nv16(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_sharp_primary_nv(Object *obj, Error **errp);
void msm5xxx_poc_set_sharp_primary_nv(Object *obj, const char *value, Error **errp);
bool msm5xxx_poc_get_amd_adjacent_nv(Object *obj, Error **errp);
void msm5xxx_poc_set_amd_adjacent_nv(Object *obj, bool value, Error **errp);
void msm5xxx_poc_set_amd_x16_nor(Object *obj, const char *value,
                                         Error **errp);
void msm5xxx_poc_set_mapped_primary_x16_nor(Object *obj,
                                                    const char *value,
                                                    Error **errp);
char *msm5xxx_poc_get_rex_irq(Object *obj, Error **errp);
void msm5xxx_poc_set_rex_irq(Object *obj, const char *value,
                                     Error **errp);
char *msm5xxx_poc_get_rex_static_c80(Object *obj, Error **errp);
void msm5xxx_poc_set_rex_static_c80(Object *obj, const char *value,
                                            Error **errp);
char *msm5xxx_poc_get_rex_sv130(Object *obj, Error **errp);
void msm5xxx_poc_set_rex_sv130(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_rex_copied_c80(Object *obj, Error **errp);
void msm5xxx_poc_set_rex_copied_c80(Object *obj, const char *value,
                                          Error **errp);
char *msm5xxx_poc_get_raw_nand_main(Object *obj, Error **errp);
void msm5xxx_poc_set_raw_nand_main(Object *obj, const char *value,
                                           Error **errp);
char *msm5xxx_poc_get_raw_nand_ready(Object *obj, Error **errp);
void msm5xxx_poc_set_raw_nand_ready(Object *obj, const char *value,
                                         Error **errp);
char *msm5xxx_poc_get_eeprom_gpio(Object *obj, Error **errp);
void msm5xxx_poc_set_eeprom_gpio(Object *obj, const char *value,
                                         Error **errp);
void msm5xxx_poc_get_watchdog_register(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp);
void msm5xxx_poc_set_watchdog_register(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp);
void msm5xxx_poc_get_watchdog_mask(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp);
void msm5xxx_poc_set_watchdog_mask(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp);
void msm5xxx_poc_get_watchdog_timeout_ms(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp);
void msm5xxx_poc_set_watchdog_timeout_ms(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp);
char *msm5xxx_poc_get_sbi_battery_input(Object *obj, Error **errp);
void msm5xxx_poc_set_sbi_battery_input(Object *obj, const char *value,
                                            Error **errp);
void msm5xxx_poc_get_board_adc_value(Object *obj, Visitor *v,
                                             const char *name, void *opaque,
                                             Error **errp);
void msm5xxx_poc_set_board_adc_value(Object *obj, Visitor *v,
                                             const char *name, void *opaque,
                                             Error **errp);
void msm5xxx_poc_set_dc0_board_adc_value(Object *obj, Visitor *v,
                                                 const char *name,
                                                 void *opaque, Error **errp);
void msm5xxx_poc_get_dc0_battery_mux(Object *obj, Visitor *v,
                                                 const char *name,
                                                 void *opaque, Error **errp);
void msm5xxx_poc_set_dc0_battery_mux(Object *obj, Visitor *v,
                                                 const char *name,
                                                 void *opaque, Error **errp);
char *msm5xxx_poc_get_memory_profile(Object *obj, Error **errp);
void msm5xxx_poc_set_memory_profile(Object *obj, const char *value,
                                            Error **errp);
char *msm5xxx_poc_get_ram_reserved(Object *obj, Error **errp);
void msm5xxx_poc_set_ram_reserved(Object *obj, const char *value,
                                         Error **errp);
char *msm5xxx_poc_get_searcher_register_inputs(Object *obj, Error **errp);
void msm5xxx_poc_set_searcher_register_inputs(Object *obj, const char *value,
                                               Error **errp);
bool msm5xxx_poc_get_access_response_probe(Object *obj, Error **errp);
void msm5xxx_poc_set_access_response_probe(Object *obj, bool value,
                                                 Error **errp);
char *msm5xxx_poc_get_access_assignment_code(Object *obj, Error **errp);
void msm5xxx_poc_set_access_assignment_code(Object *obj, const char *value,
                                                  Error **errp);
char *msm5xxx_poc_get_tx_init_probe(Object *obj, Error **errp);
void msm5xxx_poc_set_tx_init_probe(Object *obj, const char *value,
                                        Error **errp);
char *msm5xxx_poc_get_decoder_init_probe(Object *obj, Error **errp);
void msm5xxx_poc_set_decoder_init_probe(Object *obj, const char *value,
                                        Error **errp);
char *msm5xxx_poc_get_decoder_sync_source(Object *obj, Error **errp);
void msm5xxx_poc_set_decoder_sync_source(Object *obj, const char *value,
                                               Error **errp);
char *msm5xxx_poc_get_decoder_paging_source(Object *obj, Error **errp);
void msm5xxx_poc_set_decoder_paging_source(Object *obj, const char *value,
                                                 Error **errp);
char *msm5xxx_poc_get_decoder_traffic_source(Object *obj, Error **errp);
void msm5xxx_poc_set_decoder_traffic_source(Object *obj, const char *value,
                                                 Error **errp);
char *msm5xxx_poc_get_decoder_traffic_frame(Object *obj, Error **errp);
void msm5xxx_poc_set_decoder_traffic_frame(Object *obj, const char *value,
                                                Error **errp);
void msm5xxx_poc_set_decoder_traffic_response(Object *obj, const char *value,
                                                   Error **errp);
char *msm5xxx_poc_get_traffic_service_source(Object *obj, Error **errp);
void msm5xxx_poc_set_traffic_service_source(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_virtual_service(Object *obj, Error **errp);
void msm5xxx_poc_set_virtual_service(Object *obj, const char *value,
                                             Error **errp);
char *msm5xxx_poc_get_legacy_cdma(Object *obj, Error **errp);
void msm5xxx_poc_set_legacy_cdma(Object *obj, const char *value,
                                        Error **errp);
char *msm5xxx_poc_get_legacy_search(Object *obj, Error **errp);
void msm5xxx_poc_set_legacy_search(Object *obj, const char *value,
                                          Error **errp);
char *msm5xxx_poc_get_legacy_profile(Object *obj, Error **errp);
void msm5xxx_poc_set_legacy_profile(Object *obj, const char *value,
                                           Error **errp);
char *msm5xxx_poc_get_legacy_decoder(Object *obj, Error **errp);
void msm5xxx_poc_set_legacy_decoder(Object *obj, const char *value,
                                            Error **errp);
char *msm5xxx_poc_get_gpio_input_edge_irq(Object *obj, Error **errp);
void msm5xxx_poc_set_gpio_input_edge_irq(Object *obj, const char *value,
                                           Error **errp);
char *get_verification_pause(Object *obj, Error **errp);
void set_verification_pause(Object *obj, const char *value, Error **errp);
char *get_verification_lcd_pending(Object *obj, Error **errp);
char *msm5xxx_poc_get_searcher_register_access_summary(Object *obj,
                                                       Error **errp);
char *msm5xxx_poc_get_decoder_register_access_summary(Object *obj,
                                                      Error **errp);
void msm5xxx_poc_machine_class_init(ObjectClass *oc, const void *data);
bool msm5xxx_poc_ma3_ram_overlap_profile_valid(
    const MSM5xxxPOCMachineState *s, uint64_t ram_size);
bool msm5xxx_poc_get_audio_packet_sequence(Object *obj, Error **errp);
hwaddr msm5xxx_poc_dmd_program_port_address(MSM5xxxPOCMachineState *s,
                                             unsigned index);
void msm5xxx_poc_dmd_program_reset(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_dmd_program_ops;
void msm5xxx_poc_dmd_5500_complete(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_dmd_5500_start_ops;
extern const MemoryRegionOps msm5xxx_poc_dmd_5500_completion_ops;
extern const MemoryRegionOps msm5xxx_poc_dmd_5500_status_ops;
bool msm5xxx_poc_get_dmd_programming(Object *obj, Error **errp);
void msm5xxx_poc_set_dmd_programming(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_dmd_program_readback_760(Object *obj, Error **errp);
void msm5xxx_poc_set_dmd_program_readback_760(Object *obj, bool value,
                                               Error **errp);
bool msm5xxx_poc_get_dmd_5500_device(Object *obj, Error **errp);
void msm5xxx_poc_set_dmd_5500_device(Object *obj, bool value, Error **errp);
void msm5xxx_poc_get_dc0_board_adc_value(Object *obj, Visitor *v,
                                                 const char *name,
                                                 void *opaque, Error **errp);
char *msm5xxx_poc_get_dinor_part(Object *obj, Error **errp);
void msm5xxx_poc_set_dinor_part(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_matrix_halfword_wire_sites(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_halfword_wire_sites(Object *obj, const char *value, Error **errp);
bool msm5xxx_poc_get_searcher_register_model(Object *obj, Error **errp);
void msm5xxx_poc_set_searcher_register_model(Object *obj, bool value,
                                             Error **errp);
bool msm5xxx_poc_get_decoder_register_model(Object *obj, Error **errp);
void msm5xxx_poc_set_decoder_register_model(Object *obj, bool value,
                                            Error **errp);


extern const MemoryRegionOps msm5xxx_poc_legacy_rf_ops;
void msm5xxx_poc_legacy_rf_low_edge(MSM5xxxPOCMachineState *s,
                                         uint16_t old, uint16_t value);
void msm5xxx_poc_legacy_decoder_tick(void *opaque);
void msm5xxx_poc_legacy_roll_tick(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_legacy_decoder_ops;
extern const MemoryRegionOps msm5xxx_poc_legacy_combiner_ops;
extern const MemoryRegionOps msm5xxx_poc_sbi_ops;
extern const MemoryRegionOps msm5xxx_poc_page_nor_ops;
void msm5xxx_poc_page_nor_reset(void *opaque);
void msm5xxx_poc_sbi_a00_reset(void *opaque);
uint64_t msm5xxx_poc_sbi_a80_read(void *opaque, hwaddr offset,
                                        unsigned size);
void msm5xxx_poc_sbi_a80_write(void *opaque, hwaddr offset,
                                     uint64_t value, unsigned size);
extern const MemoryRegionOps msm5xxx_poc_sbi_a00_ops;
extern const MemoryRegionOps msm5xxx_poc_sbi_a80_ops;
extern const MemoryRegionOps msm5xxx_poc_dc0_ops;
void msm5xxx_poc_lcd_trace_write(MSM5xxxPOCMachineState *s,
                                        hwaddr address, uint64_t value,
                                        unsigned size);
void msm5xxx_poc_raw_nand_controller_reset(
    MSM5xxxPOCMachineState *s);
uint64_t msm5xxx_poc_raw_nand_ready_read(
    void *opaque, hwaddr offset, unsigned size);
void msm5xxx_poc_raw_nand_ready_write(
    void *opaque, hwaddr offset, uint64_t value, unsigned size);
extern const MemoryRegionOps msm5xxx_poc_raw_nand_ready_gpio_ops;
const MemoryRegionOps *msm5xxx_poc_raw_nand_ready_ops_for(
    const MSM5xxxPOCMachineState *s);
extern const MemoryRegionOps msm5xxx_poc_raw_nand_command_ops;
extern const MemoryRegionOps msm5xxx_poc_raw_nand_address_ops;
extern const MemoryRegionOps msm5xxx_poc_raw_nand_data_ops;
bool msm5xxx_poc_audio_packet_read(MSM5xxxPOCMachineState *s,
                                         hwaddr address, unsigned size,
                                         uint64_t *value);
bool msm5xxx_poc_audio_packet_write(MSM5xxxPOCMachineState *s,
                                          hwaddr address, uint64_t value,
                                          unsigned size);
extern const MemoryRegionOps msm5xxx_poc_audio_packet_ops;
extern const MemoryRegionOps msm5xxx_poc_lcd029_ops;
char *msm5xxx_poc_get_lcd029(Object *obj, Error **errp);
void msm5xxx_poc_set_lcd029(Object *obj, const char *value, Error **errp);
extern const MemoryRegionOps msm5xxx_poc_lcd_aperture_ops;
int msm5xxx_poc_ma5_shared_lcd_port(const MSM5xxxPOCMachineState *s);
extern const MemoryRegionOps msm5xxx_poc_ma5_shared_lcd_ops;
bool msm5xxx_poc_intel_adjacent_valid(const MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_sharp_boot_block(const MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_sharp_primary_valid(const MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_amd_mapping_valid(const MSM5xxxPOCMachineState *s,
                                         uint64_t ram_size);
bool msm5xxx_poc_direct_lcd_audio_conflict(const MSM5xxxPOCMachineState *s);
void msm5xxx_poc_direct_lcd_reset(MSM5xxxPOCMachineState *s);
extern const MemoryRegionOps msm5xxx_poc_direct_lcd_ops;
extern const MemoryRegionOps msm5xxx_poc_direct_lcd_control_ops;
extern const MemoryRegionOps msm5xxx_poc_lcd_ops;
uint64_t msm5xxx_poc_read(void *opaque, hwaddr offset, unsigned size);
void msm5xxx_poc_write(void *opaque, hwaddr offset,
                              uint64_t value, unsigned size);
void msm5xxx_poc_audio_reset(void *opaque);
void msm5xxx_poc_small_nand_poison(MSM5xxxPOCMachineState *s,
                                          const char *operation);
bool msm5xxx_poc_small_nand_sync(MSM5xxxPOCMachineState *s,
                                       uint64_t now);
void msm5xxx_poc_small_nand_arm(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_small_nand_reset(void *opaque);
void msm5xxx_poc_small_nand_init(MachineState *machine,
                                       MSM5xxxPOCMachineState *s, Error **errp);
void msm5xxx_poc_companion_init(MachineState *machine,
                                       MSM5xxxPOCMachineState *s, Error **errp);
char *msm5xxx_poc_get_companion_link(Object *obj, Error **errp);
void msm5xxx_poc_set_companion_link(Object *obj, const char *value,
                                           Error **errp);
char *msm5xxx_poc_get_small_nand_state(Object *obj, Error **errp);
char *msm5xxx_poc_get_small_nand(Object *obj, Error **errp);
void msm5xxx_poc_set_small_nand(Object *obj, const char *value,
                                       Error **errp);
char *msm5xxx_poc_get_nand_part(Object *obj, Error **errp);
void msm5xxx_poc_set_nand_part(Object *obj, const char *value, Error **errp);
bool msm5xxx_poc_boot_storage_guest(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_boot_storage_hex(const char *value, uint32_t *out,
                                         unsigned count);
void msm5xxx_poc_boot_keysense_reset(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_boot_keysense_init(MachineState *machine,
                                          MSM5xxxPOCMachineState *s,
                                          Error **errp);
void msm5xxx_poc_boot_contact_init(MachineState *machine,
                                         MSM5xxxPOCMachineState *s,
                                         Error **errp);
char *msm5xxx_poc_get_boot_contact(Object *obj, Error **errp);
void msm5xxx_poc_set_boot_contact(Object *obj, const char *value,
                                        Error **errp);
char *msm5xxx_poc_get_boot_contact_state(Object *obj, Error **errp);
void msm5xxx_poc_gpio_lcd_init(MachineState *machine,
                                      MSM5xxxPOCMachineState *s, Error **errp);
char *msm5xxx_poc_get_gpio_lcd(Object *obj, Error **errp);
void msm5xxx_poc_set_gpio_lcd(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_gpio_lcd_state(Object *obj, Error **errp);
bool msm5xxx_poc_get_gpio728_raster(Object *obj, Error **errp);
void msm5xxx_poc_set_gpio728_raster(Object *obj, bool value, Error **errp);
void msm5xxx_poc_gpio728_raster_init(MachineState *machine,
                                           MSM5xxxPOCMachineState *s);
char *msm5xxx_poc_get_boot_keysense_release(Object *obj, Error **errp);
void msm5xxx_poc_set_boot_keysense_release(Object *obj, const char *value,
                                                 Error **errp);
char *msm5xxx_poc_get_boot_keysense_state(Object *obj, Error **errp);
char *msm5xxx_poc_get_spi_nv_source_geometry(Object *obj, Error **errp);
void msm5xxx_poc_set_spi_nv_source_geometry(Object *obj, const char *value,
                                                  Error **errp);
void msm5xxx_poc_spi_nv_sync(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_spi_nv_reset(void *opaque);
void msm5xxx_poc_spi_nv_init(MachineState *machine,
                                   MSM5xxxPOCMachineState *s, Error **errp);
char *msm5xxx_poc_get_spi_nv_write_ns(Object *obj, Error **errp);
void msm5xxx_poc_set_spi_nv_write_ns(Object *obj, const char *value,
                                          Error **errp);
char *msm5xxx_poc_get_spi_nv_state(Object *obj, Error **errp);
void msm5xxx_poc_protected_reset(void *opaque);
char *msm5xxx_poc_get_protected(Object *obj, Error **errp);
char *msm5xxx_poc_get_protected_stats(Object *obj, Error **errp);
void msm5xxx_poc_set_protected(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_protected_source(Object *obj, Error **errp);
void msm5xxx_poc_set_protected_source(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_protected_bank(Object *obj, Error **errp);
void msm5xxx_poc_set_protected_bank(Object *obj, const char *value,
                                           Error **errp);
void msm5xxx_poc_protected_realize(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_ram_reserved_valid(MSM5xxxPOCMachineState *s);
char *msm5xxx_poc_get_whole_primary_x16(Object *obj, Error **errp);
void msm5xxx_poc_set_whole_primary_x16(Object *obj, const char *value,
                                             Error **errp);
bool msm5xxx_poc_configure_whole_primary(MSM5xxxPOCMachineState *s,
                                               Error **errp);
bool msm5xxx_poc_external_uart_configuration_valid(
    MSM5xxxPOCMachineState *s);
extern const MemoryRegionOps msm5xxx_poc_external_uart_ops;
extern const MemoryRegionOps msm5xxx_poc_indexed_18_ops;
void msm5xxx_poc_indexed_18_reset(void *opaque);
void msm5xxx_poc_external_lcd_18_window_reset(void *opaque);
void msm5xxx_poc_external_lcd_register_reset(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_external_lcd_18_window_ops;
extern const MemoryRegionOps msm5xxx_poc_external_lcd_ops;
uint64_t msm5xxx_poc_gpio_input_merge(MSM5xxxPOCMachineState *s,
                                              hwaddr address, uint64_t value,
                                              unsigned size);
void msm5xxx_poc_gpio_pmic_serial_reset(void *opaque);
void msm5xxx_poc_pmic_control_init(MachineState *machine,
                                         MSM5xxxPOCMachineState *s);
char *msm5xxx_poc_get_pmic_control(Object *obj, Error **errp);
void msm5xxx_poc_set_pmic_control(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_pmic_control_state(Object *obj, Error **errp);
uint64_t msm5xxx_poc_gpio_bank_read(void *opaque, hwaddr offset,
                                           unsigned size);
void msm5xxx_poc_gpio_bank_write(void *opaque, hwaddr offset,
                                        uint64_t value, unsigned size);
extern const MemoryRegionOps msm5xxx_poc_gpio_bank_ops;
extern const MemoryRegionOps msm5xxx_poc_experimental_status_ops;
void msm5xxx_poc_boot_events_irq(MSM5xxxPOCMachineState *s);
uint64_t msm5xxx_poc_boot_rex_ticks(void);
void msm5xxx_poc_boot_rex_expired(void *opaque);
void msm5xxx_poc_boot_rex_schedule(MSM5xxxPOCMachineState *s,
                                          uint32_t value);
void msm5xxx_poc_boot_legacy_reset(void *opaque);
void msm5xxx_poc_boot_legacy_init(MachineState *machine,
                                         MSM5xxxPOCMachineState *s);
void msm5xxx_poc_boot_legacy_map_reset(void *opaque);
void msm5xxx_poc_boot_legacy_map_init(MachineState *machine,
                                             MSM5xxxPOCMachineState *s);
void msm5xxx_poc_dsp_port_legacy_write(
    MSM5xxxPOCMachineState *s, unsigned index, hwaddr offset,
    uint64_t value, unsigned size);
bool msm5xxx_poc_dsp_port_enabled(const MSM5xxxPOCMachineState *s);
uint32_t msm5xxx_poc_dsp_port_irq_mask(const MSM5xxxPOCMachineState *s);
uint32_t msm5xxx_poc_dsp_port_pending(const MSM5xxxPOCMachineState *s);
void msm5xxx_poc_dsp_port_ack(MSM5xxxPOCMachineState *s, uint32_t bits);
extern const MemoryRegionOps msm5xxx_poc_boot_events_ops;
extern const MemoryRegionOps msm5xxx_poc_boot_presence_ops;
extern const MemoryRegionOps msm5xxx_poc_boot_lcd_ops;
extern const MemoryRegionOps msm5xxx_poc_boot_video_ops;
void msm5xxx_poc_boot_nand_reset(void *opaque);
char *msm5xxx_poc_get_boot_control_windows(Object *obj, Error **errp);
void msm5xxx_poc_set_boot_control_windows(Object *obj, const char *value,
                                          Error **errp);
char *msm5xxx_poc_get_a80_timer_stats(Object *obj, Error **errp);
extern const MemoryRegionOps msm5xxx_poc_boot_keys_ops;
void msm5xxx_poc_boot_control_init(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_boot_nand_init(MachineState *machine,
                                       MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_external_lcd_18_data_configuration_valid(
    MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_matrix_wires_conflict(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_matrix_wire_board_status_descriptor_valid(
    MSM5xxxPOCMachineState *s, uint64_t ram_start, uint64_t ram_end);
bool msm5xxx_poc_matrix_encoded_conflict(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_init(MachineState *machine);
uint32_t msm5xxx_poc_upper_nor_base(const MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_get_sbi(Object *obj, Error **errp);
bool msm5xxx_poc_get_audio_pcm(Object *obj, Error **errp);
bool msm5xxx_poc_get_tone(Object *obj, Error **errp);
void msm5xxx_poc_set_tone(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_tone_log(Object *obj, Error **errp);
void msm5xxx_poc_set_tone_log(Object *obj, bool value, Error **errp);
void msm5xxx_poc_set_audio_pcm(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_ma5_pcm_output(Object *obj, Error **errp);
void msm5xxx_poc_set_ma5_pcm_output(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_audio_readback(Object *obj, Error **errp);
void msm5xxx_poc_set_audio_readback(Object *obj, bool value, Error **errp);
char *msm5xxx_poc_get_ma5_byte_ns(Object *obj, Error **errp);
void msm5xxx_poc_set_ma5_byte_ns(Object *obj, const char *value,
                                       Error **errp);
char *msm5xxx_poc_get_ma5_clki_hz(Object *obj, Error **errp);
void msm5xxx_poc_set_ma5_clki_hz(Object *obj, const char *value,
                                      Error **errp);
char *msm5xxx_poc_get_ma5_target_rate_hz(Object *obj, Error **errp);
void msm5xxx_poc_set_ma5_target_rate_hz(Object *obj, const char *value,
                                               Error **errp);
char *msm5xxx_poc_get_ma5_irq_route(Object *obj, Error **errp);
void msm5xxx_poc_set_ma5_irq_route(Object *obj, const char *value,
                                         Error **errp);
char *msm5xxx_poc_get_ma3_gpio_irq(Object *obj, Error **errp);
void msm5xxx_poc_set_ma3_gpio_irq(Object *obj, const char *value,
                                          Error **errp);
void msm5xxx_poc_set_audio_packet_sequence(Object *obj, bool value,
                                                Error **errp);
bool msm5xxx_poc_get_audio_packet_clear_pulse(Object *obj, Error **errp);
void msm5xxx_poc_set_audio_packet_clear_pulse(Object *obj, bool value,
                                                   Error **errp);
bool msm5xxx_poc_get_sbi_a00(Object *obj, Error **errp);
void msm5xxx_poc_set_sbi_a00(Object *obj, bool value, Error **errp);
void msm5xxx_poc_set_sbi(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_direct_lcd(Object *obj, Error **errp);
void msm5xxx_poc_set_direct_lcd(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_upper_x8_nor(Object *obj, Error **errp);
void msm5xxx_poc_set_upper_x8_nor(Object *obj, bool value,
                                         Error **errp);
char *msm5xxx_poc_get_upper_nor_base(Object *obj, Error **errp);
void msm5xxx_poc_set_upper_nor_base(Object *obj, const char *value,
                                           Error **errp);
bool msm5xxx_poc_get_upper_x16_nor(Object *obj, Error **errp);
void msm5xxx_poc_set_upper_x16_nor(Object *obj, bool value,
                                          Error **errp);
bool msm5xxx_poc_get_display_native(Object *obj, Error **errp);
void msm5xxx_poc_set_display_native(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_lcd_trace(Object *obj, Error **errp);
void msm5xxx_poc_set_lcd_trace(Object *obj, bool value, Error **errp);
char *msm5xxx_poc_get_lcd_trace_chardev(Object *obj, Error **errp);
void msm5xxx_poc_set_lcd_trace_chardev(Object *obj, const char *value,
                                               Error **errp);
char *msm5xxx_poc_get_input_chardev(Object *obj, Error **errp);
void msm5xxx_poc_set_input_chardev(Object *obj, const char *value,
                                           Error **errp);
char *msm5xxx_poc_get_audio_stream_chardev(Object *obj, Error **errp);
void msm5xxx_poc_set_audio_stream_chardev(Object *obj,
                                                  const char *value,
                                                  Error **errp);
char *msm5xxx_poc_get_fujitsu_x16_nor(Object *obj, Error **errp);
char *msm5xxx_poc_get_primary_x16_nor(Object *obj, Error **errp);
char *msm5xxx_poc_get_record_x16_nor(Object *obj, Error **errp);
char *msm5xxx_poc_get_intel_x16_nor(Object *obj, Error **errp);
char *msm5xxx_poc_get_amd_x16_nor(Object *obj, Error **errp);
char *msm5xxx_poc_get_mapped_primary_x16_nor(Object *obj,
                                                     Error **errp);
char *msm5xxx_poc_get_matrix_input(Object *obj, Error **errp);
char *msm5xxx_poc_get_board_status_input(Object *obj, Error **errp);
char *msm5xxx_poc_get_board_status_peer(Object *obj, Error **errp);
void msm5xxx_poc_set_board_status_peer(Object *obj, const char *value,
                                             Error **errp);
char *msm5xxx_poc_get_board_revision(Object *obj, Error **errp);
void msm5xxx_poc_set_board_revision(Object *obj, const char *value,
                                            Error **errp);
void msm5xxx_poc_set_board_status_input(Object *obj, const char *value,
                                                Error **errp);
char *msm5xxx_poc_get_board_status_descriptor(Object *obj, Error **errp);
void msm5xxx_poc_set_board_status_descriptor(Object *obj,
                                                      const char *value,
                                                      Error **errp);
char *msm5xxx_poc_get_audio_aperture(Object *obj, Error **errp);
void msm5xxx_poc_set_audio_aperture(Object *obj, const char *value,
                                            Error **errp);
char *msm5xxx_poc_get_audio_irq_route(Object *obj, Error **errp);
void msm5xxx_poc_set_audio_irq_route(Object *obj, const char *value,
                                            Error **errp);
void msm5xxx_poc_set_matrix_input(Object *obj, const char *value,
                                          Error **errp);
char *msm5xxx_poc_get_matrix_halfword(Object *obj, Error **errp);
char *msm5xxx_poc_get_matrix_halfword_wires(Object *obj, Error **errp);
char *msm5xxx_poc_get_matrix_halfword_five_wires(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_halfword(Object *obj, const char *value,
                                             Error **errp);
char *msm5xxx_poc_get_matrix_third_port(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_third_port(Object *obj, const char *value,
                                              Error **errp);
char *msm5xxx_poc_get_matrix_key_irq(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_key_irq(Object *obj, const char *value,
                                           Error **errp);
char *msm5xxx_poc_get_matrix_halfword_wire_registers(Object *obj,
                                                         Error **errp);
void msm5xxx_poc_set_matrix_halfword_wire_registers(Object *obj,
    const char *value, Error **errp);
void msm5xxx_poc_set_matrix_halfword_wires(Object *obj,
    const char *value, Error **errp);
void msm5xxx_poc_set_matrix_halfword_five_wires(Object *obj,
    const char *value, Error **errp);
char *msm5xxx_poc_get_matrix_encoded_ports(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_encoded_ports(Object *obj,
                                                  const char *value,
                                                  Error **errp);
char *msm5xxx_poc_get_matrix_contact_input(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_contact_input(Object *obj,
                                                       const char *value,
                                                       Error **errp);
char *msm5xxx_poc_get_matrix_external_wires(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_external_wires(Object *obj,
                                                  const char *value,
                                                  Error **errp);
char *msm5xxx_poc_get_matrix_gpio(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_gpio(Object *obj, const char *value,
                                       Error **errp);
char *msm5xxx_poc_get_matrix_gpio_five_senses(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_gpio_five_senses(Object *obj, const char *value,
                                             Error **errp);
void msm5xxx_poc_set_fujitsu_x16_nor(Object *obj, const char *value,
                                             Error **errp);
void msm5xxx_poc_set_primary_x16_nor(Object *obj, const char *value,
                                             Error **errp);
void msm5xxx_poc_set_record_x16_nor(Object *obj, const char *value,
                                            Error **errp);
void msm5xxx_poc_set_intel_x16_nor(Object *obj, const char *value,
                                           Error **errp);
char *msm5xxx_poc_get_intel_adjacent_nv(Object *obj, Error **errp);
void msm5xxx_poc_set_intel_adjacent_nv(Object *obj, const char *value,
                                             Error **errp);
char *msm5xxx_poc_get_intel_adjacent_nv16(Object *obj, Error **errp);
void msm5xxx_poc_set_intel_adjacent_nv16(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_sharp_primary_nv(Object *obj, Error **errp);
void msm5xxx_poc_set_sharp_primary_nv(Object *obj, const char *value, Error **errp);
bool msm5xxx_poc_get_amd_adjacent_nv(Object *obj, Error **errp);
void msm5xxx_poc_set_amd_adjacent_nv(Object *obj, bool value, Error **errp);
void msm5xxx_poc_set_amd_x16_nor(Object *obj, const char *value,
                                         Error **errp);
void msm5xxx_poc_set_mapped_primary_x16_nor(Object *obj,
                                                    const char *value,
                                                    Error **errp);
char *msm5xxx_poc_get_rex_irq(Object *obj, Error **errp);
void msm5xxx_poc_set_rex_irq(Object *obj, const char *value,
                                     Error **errp);
char *msm5xxx_poc_get_rex_static_c80(Object *obj, Error **errp);
void msm5xxx_poc_set_rex_static_c80(Object *obj, const char *value,
                                            Error **errp);
char *msm5xxx_poc_get_rex_sv130(Object *obj, Error **errp);
void msm5xxx_poc_set_rex_sv130(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_rex_copied_c80(Object *obj, Error **errp);
void msm5xxx_poc_set_rex_copied_c80(Object *obj, const char *value,
                                          Error **errp);
char *msm5xxx_poc_get_raw_nand_main(Object *obj, Error **errp);
void msm5xxx_poc_set_raw_nand_main(Object *obj, const char *value,
                                           Error **errp);
char *msm5xxx_poc_get_raw_nand_ready(Object *obj, Error **errp);
void msm5xxx_poc_set_raw_nand_ready(Object *obj, const char *value,
                                         Error **errp);
char *msm5xxx_poc_get_eeprom_gpio(Object *obj, Error **errp);
void msm5xxx_poc_set_eeprom_gpio(Object *obj, const char *value,
                                         Error **errp);
void msm5xxx_poc_get_watchdog_register(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp);
void msm5xxx_poc_set_watchdog_register(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp);
void msm5xxx_poc_get_watchdog_mask(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp);
void msm5xxx_poc_set_watchdog_mask(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp);
void msm5xxx_poc_get_watchdog_timeout_ms(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp);
void msm5xxx_poc_set_watchdog_timeout_ms(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp);
char *msm5xxx_poc_get_sbi_battery_input(Object *obj, Error **errp);
void msm5xxx_poc_set_sbi_battery_input(Object *obj, const char *value,
                                            Error **errp);
void msm5xxx_poc_get_board_adc_value(Object *obj, Visitor *v,
                                             const char *name, void *opaque,
                                             Error **errp);
void msm5xxx_poc_set_board_adc_value(Object *obj, Visitor *v,
                                             const char *name, void *opaque,
                                             Error **errp);
void msm5xxx_poc_set_dc0_board_adc_value(Object *obj, Visitor *v,
                                                 const char *name,
                                                 void *opaque, Error **errp);
void msm5xxx_poc_get_dc0_battery_mux(Object *obj, Visitor *v,
                                                 const char *name,
                                                 void *opaque, Error **errp);
void msm5xxx_poc_set_dc0_battery_mux(Object *obj, Visitor *v,
                                                 const char *name,
                                                 void *opaque, Error **errp);
char *msm5xxx_poc_get_memory_profile(Object *obj, Error **errp);
void msm5xxx_poc_set_memory_profile(Object *obj, const char *value,
                                            Error **errp);
char *msm5xxx_poc_get_ram_reserved(Object *obj, Error **errp);
void msm5xxx_poc_set_ram_reserved(Object *obj, const char *value,
                                         Error **errp);
char *msm5xxx_poc_get_searcher_register_inputs(Object *obj, Error **errp);
void msm5xxx_poc_set_searcher_register_inputs(Object *obj, const char *value,
                                               Error **errp);
bool msm5xxx_poc_get_access_response_probe(Object *obj, Error **errp);
void msm5xxx_poc_set_access_response_probe(Object *obj, bool value,
                                                 Error **errp);
char *msm5xxx_poc_get_access_assignment_code(Object *obj, Error **errp);
void msm5xxx_poc_set_access_assignment_code(Object *obj, const char *value,
                                                  Error **errp);
char *msm5xxx_poc_get_tx_init_probe(Object *obj, Error **errp);
void msm5xxx_poc_set_tx_init_probe(Object *obj, const char *value,
                                        Error **errp);
char *msm5xxx_poc_get_decoder_init_probe(Object *obj, Error **errp);
void msm5xxx_poc_set_decoder_init_probe(Object *obj, const char *value,
                                        Error **errp);
char *msm5xxx_poc_get_decoder_sync_source(Object *obj, Error **errp);
void msm5xxx_poc_set_decoder_sync_source(Object *obj, const char *value,
                                               Error **errp);
char *msm5xxx_poc_get_decoder_paging_source(Object *obj, Error **errp);
void msm5xxx_poc_set_decoder_paging_source(Object *obj, const char *value,
                                                 Error **errp);
char *msm5xxx_poc_get_decoder_traffic_source(Object *obj, Error **errp);
void msm5xxx_poc_set_decoder_traffic_source(Object *obj, const char *value,
                                                 Error **errp);
char *msm5xxx_poc_get_decoder_traffic_frame(Object *obj, Error **errp);
void msm5xxx_poc_set_decoder_traffic_frame(Object *obj, const char *value,
                                                Error **errp);
void msm5xxx_poc_set_decoder_traffic_response(Object *obj, const char *value,
                                                   Error **errp);
char *msm5xxx_poc_get_traffic_service_source(Object *obj, Error **errp);
void msm5xxx_poc_set_traffic_service_source(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_virtual_service(Object *obj, Error **errp);
void msm5xxx_poc_set_virtual_service(Object *obj, const char *value,
                                             Error **errp);
char *msm5xxx_poc_get_legacy_cdma(Object *obj, Error **errp);
void msm5xxx_poc_set_legacy_cdma(Object *obj, const char *value,
                                        Error **errp);
char *msm5xxx_poc_get_legacy_search(Object *obj, Error **errp);
void msm5xxx_poc_set_legacy_search(Object *obj, const char *value,
                                          Error **errp);
char *msm5xxx_poc_get_legacy_profile(Object *obj, Error **errp);
void msm5xxx_poc_set_legacy_profile(Object *obj, const char *value,
                                           Error **errp);
char *msm5xxx_poc_get_legacy_decoder(Object *obj, Error **errp);
void msm5xxx_poc_set_legacy_decoder(Object *obj, const char *value,
                                            Error **errp);
char *msm5xxx_poc_get_gpio_input_edge_irq(Object *obj, Error **errp);
void msm5xxx_poc_set_gpio_input_edge_irq(Object *obj, const char *value,
                                           Error **errp);
char *get_verification_pause(Object *obj, Error **errp);
void set_verification_pause(Object *obj, const char *value, Error **errp);
char *get_verification_lcd_pending(Object *obj, Error **errp);
char *msm5xxx_poc_get_searcher_register_access_summary(Object *obj,
                                                       Error **errp);
char *msm5xxx_poc_get_decoder_register_access_summary(Object *obj,
                                                      Error **errp);
void msm5xxx_poc_machine_class_init(ObjectClass *oc, const void *data);
bool msm5xxx_poc_ma3_ram_overlap_profile_valid(
    const MSM5xxxPOCMachineState *s, uint64_t ram_size);
bool msm5xxx_poc_get_audio_packet_sequence(Object *obj, Error **errp);
hwaddr msm5xxx_poc_dmd_program_port_address(MSM5xxxPOCMachineState *s,
                                             unsigned index);
void msm5xxx_poc_dmd_program_reset(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_dmd_program_ops;
void msm5xxx_poc_dmd_5500_complete(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_dmd_5500_start_ops;
extern const MemoryRegionOps msm5xxx_poc_dmd_5500_completion_ops;
extern const MemoryRegionOps msm5xxx_poc_dmd_5500_status_ops;
bool msm5xxx_poc_get_dmd_programming(Object *obj, Error **errp);
void msm5xxx_poc_set_dmd_programming(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_dmd_program_readback_760(Object *obj, Error **errp);
void msm5xxx_poc_set_dmd_program_readback_760(Object *obj, bool value,
                                               Error **errp);
bool msm5xxx_poc_get_dmd_5500_device(Object *obj, Error **errp);
void msm5xxx_poc_set_dmd_5500_device(Object *obj, bool value, Error **errp);
void msm5xxx_poc_get_dc0_board_adc_value(Object *obj, Visitor *v,
                                                 const char *name,
                                                 void *opaque, Error **errp);
char *msm5xxx_poc_get_dinor_part(Object *obj, Error **errp);
void msm5xxx_poc_set_dinor_part(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_matrix_halfword_wire_sites(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_halfword_wire_sites(Object *obj, const char *value, Error **errp);
bool msm5xxx_poc_get_searcher_register_model(Object *obj, Error **errp);
void msm5xxx_poc_set_searcher_register_model(Object *obj, bool value,
                                             Error **errp);
bool msm5xxx_poc_get_decoder_register_model(Object *obj, Error **errp);
void msm5xxx_poc_set_decoder_register_model(Object *obj, bool value,
                                            Error **errp);

/* restored base-only split source sections */



/* Shared declarations. */
extern const hwaddr msm5xxx_poc_lcd_bases[MSM5XXX_POC_LCD_PORTS];
extern const TypeInfo msm5xxx_24lcxx_typeinfo;
uint64_t msm5xxx_poc_backing_read(const uint8_t *backing,
                                         hwaddr offset, unsigned size);
void msm5xxx_poc_backing_write(uint8_t *backing, hwaddr offset,
                                      uint64_t value, unsigned size);
bool msm5xxx_poc_lcd_stream_append(MSM5xxxPOCMachineState *s,
                                          uint8_t kind, uint8_t size,
                                          uint32_t address, uint32_t value,
                                          uint32_t auxiliary);
gboolean msm5xxx_poc_input_stream_flush(void *unused,
                                                GIOCondition condition,
                                                void *opaque);
void msm5xxx_poc_board_status_stream_write(MSM5xxxPOCMachineState *s,
                                                bool peer);
void msm5xxx_poc_audio_stream_status(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_audio_pcm_telemetry(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_lcd_trace_flush(void *opaque);
int msm5xxx_poc_host_input_can_read(void *opaque);
void msm5xxx_poc_host_input_read(void *opaque, const uint8_t *buf,
                                         int size);
void msm5xxx_poc_uart_console_reset(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_uart_console_ops;
char *msm5xxx_poc_get_uart_console(Object *obj, Error **errp);
void msm5xxx_poc_set_uart_console(Object *obj, const char *value,
                                        Error **errp);
char *msm5xxx_poc_get_uart_halfword_console(Object *obj, Error **errp);
void msm5xxx_poc_set_uart_halfword_console(Object *obj,
                                                 const char *value,
                                                 Error **errp);
char *msm5xxx_poc_get_uart_console_status(Object *obj, Error **errp);
bool msm5xxx_poc_watchdog_valid(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_watchdog_expire(void *opaque);
void msm5xxx_poc_watchdog_reset(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_watchdog_ops;
extern const MemoryRegionOps msm5xxx_poc_board_revision_ops;
void msm5xxx_poc_board_status_input_write(void *opaque, hwaddr offset,
                                                  uint64_t value,
                                                  unsigned size);
extern const MemoryRegionOps msm5xxx_poc_board_status_input_ops;
bool msm5xxx_poc_board_status_peer_eeprom_shared(MSM5xxxPOCMachineState *s);
extern const MemoryRegionOps msm5xxx_poc_board_status_peer_ops;
uint8_t msm5xxx_poc_ma2_fifo_flags(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_ma2_irq_update(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_ma3_gpio_irq_rex_profile_valid(
    bool c80, bool copied, uint32_t status, uint32_t enable, uint16_t mask,
    uint32_t vector, uint32_t wrapper, uint32_t handler_slot,
    uint32_t handler, uint32_t handler_size, uint32_t callback_slot,
    uint32_t callback, uint8_t banks);
void msm5xxx_poc_ma3_gpio_irq_update(MSM5xxxPOCMachineState *s);
uint64_t msm5xxx_poc_ma3_gpio_irq_read(MSM5xxxPOCMachineState *s,
                                               hwaddr offset, unsigned size);
void msm5xxx_poc_ma3_gpio_irq_write(MSM5xxxPOCMachineState *s,
                                            hwaddr offset, uint64_t value,
                                            unsigned size);
void msm5xxx_poc_ma5_irq_update(MSM5xxxPOCMachineState *s);
uint64_t msm5xxx_poc_ma5_irq_read(MSM5xxxPOCMachineState *s,
                                        hwaddr offset, unsigned size);
void msm5xxx_poc_ma5_irq_write(MSM5xxxPOCMachineState *s,
                                     hwaddr offset, uint64_t value, unsigned size);
extern const MemoryRegionOps msm5xxx_poc_ma5_trigger_ops;
extern const MemoryRegionOps msm5xxx_poc_gpio_accessory_ops;
extern const MemoryRegionOps msm5xxx_poc_board_status_halfword_ops;
uint64_t msm5xxx_poc_halfword_backing_read(MSM5xxxPOCMachineState *s,
                                                 hwaddr offset, unsigned size);
uint32_t msm5xxx_poc_matrix_wire_registers(uint32_t port0,
                                                   uint32_t port1);
void msm5xxx_poc_matrix_wire_complete_rows(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_matrix_wire_third_port_valid(
    const MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_matrix_wire_board_shared(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_matrix_wire_registers_valid(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_matrix_wire_sense(MSM5xxxPOCMachineState *s,
                                   uint16_t backing, uint16_t *result);
extern const MemoryRegionOps msm5xxx_poc_matrix_halfword_ops;
extern const MemoryRegionOps msm5xxx_poc_matrix_encoded_row_ops;
bool msm5xxx_poc_matrix_gpio_conflict(MSM5xxxPOCMachineState *s);
uint64_t msm5xxx_poc_matrix_gpio_read(void *opaque, hwaddr offset,
                                            unsigned size);
extern const MemoryRegionOps msm5xxx_poc_matrix_input_ops;
bool msm5xxx_poc_matrix_external_word_address(uint32_t address);
extern const MemoryRegionOps msm5xxx_poc_matrix_external_ops;
void msm5xxx_poc_audio_backend_callback(void *opaque, int available);
void msm5xxx_poc_audio_pcm_cancel_watch(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_audio_verification_flush(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_ma_hw_translation_log(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_ma2_audio_tick(void *opaque);
bool msm5xxx_poc_ma5_pcm_emit(void *opaque, uint64_t first_frame,
                                     const int16_t *stereo, size_t frames);
void msm5xxx_poc_ma5_audio_tick(void *opaque);
void msm5xxx_poc_ma3_audio_tick(void *opaque);
MemTxResult msm5xxx_poc_audio_opaque_read(
    void *opaque, hwaddr offset, uint64_t *value, unsigned size,
    MemTxAttrs attrs);
MemTxResult msm5xxx_poc_audio_opaque_write(
    void *opaque, hwaddr offset, uint64_t value, unsigned size,
    MemTxAttrs attrs);
extern const MemoryRegionOps msm5xxx_poc_audio_opaque_ops;
extern const MemoryRegionOps msm5xxx_poc_audio_ram_overlap_ops;
bool msm5xxx_poc_audio_write_owned(MSM5xxxPOCMachineState *s,
                                          hwaddr offset, uint64_t value,
                                          unsigned size);
bool msm5xxx_poc_audio_read_owned(MSM5xxxPOCMachineState *s,
                                         hwaddr offset, unsigned size,
                                         uint64_t *value);
extern const MemoryRegionOps msm5xxx_poc_ma2_window_ops;
bool msm5xxx_poc_arm_b_target(uint32_t word, uint32_t address,
                                    uint32_t *target);
uint32_t msm5xxx_poc_guest_u32(hwaddr address);
void msm5xxx_poc_rex_irq_schedule(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_rex_irq_tick(void *opaque);
uint16_t msm5xxx_poc_fold_gpio_ack(uint16_t backing, uint16_t value);
extern const MemoryRegionOps msm5xxx_poc_sv130_arm_ops;
extern const MemoryRegionOps msm5xxx_poc_rex_copied_arm_ops;
extern const MemoryRegionOps msm5xxx_poc_rex_irq_ops;
extern const MemoryRegionOps msm5xxx_poc_rex_irq_arm_ops;
void msm5xxx_poc_eeprom_gpio_update(MSM5xxxPOCMachineState *s);
uint64_t msm5xxx_poc_eeprom_gpio_read(void *opaque, hwaddr offset,
                                             unsigned size);
void msm5xxx_poc_eeprom_gpio_write(void *opaque, hwaddr offset,
                                          uint64_t value, unsigned size);
extern const MemoryRegionOps msm5xxx_poc_eeprom_gpio_ops;
void msm5xxx_poc_legacy_search_complete(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_legacy_search_ops;
extern const MemoryRegionOps msm5xxx_poc_legacy_pn_ops;
extern const MemoryRegionOps msm5xxx_poc_legacy_finger_ops;
extern const MemoryRegionOps msm5xxx_poc_legacy_finger_status_ops;
bool msm5xxx_poc_radio_irq_gate(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_search2_complete(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_search2_ops;
bool msm5xxx_poc_thumb_literal(MSM5xxxPOCMachineState *s,
                                       uint32_t pc, unsigned reg, uint32_t value);
void msm5xxx_poc_search1_complete(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_search1_ops;
extern const MemoryRegionOps msm5xxx_poc_fingers_ops;
extern const MemoryRegionOps msm5xxx_poc_finger_status_ops;
bool msm5xxx_poc_decoder_bl(MSM5xxxPOCMachineState *s,
                                   uint32_t pc, uint32_t *target);
bool msm5xxx_poc_decoder_sync_gate(MSM5xxxPOCMachineState *s,
                                         uint32_t *roll_mask);
void msm5xxx_poc_traffic_service_clear(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_traffic_service_addresses(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_access_response_layout(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_tx_init_cancel(MSM5xxxPOCMachineState *s);
extern const MemoryRegionOps msm5xxx_poc_tx_fifo_ops;
void msm5xxx_poc_tx_init_fire(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_tone_ops;
void msm5xxx_poc_tone_tick(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_combiner_position_ops;
void msm5xxx_poc_decoder_register_access_record(MSM5xxxPOCMachineState *s,
                                                hwaddr address, unsigned size,
                                                bool write);
extern const MemoryRegionOps msm5xxx_poc_decoder_register_ops;
void msm5xxx_poc_decoder_init_complete(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_decoder_init_ops;
bool msm5xxx_poc_legacy_low24_gate(MSM5xxxPOCMachineState *s,
                                          uint32_t entry, uint32_t *descriptor);
bool msm5xxx_poc_legacy_fifo_copy_gate(MSM5xxxPOCMachineState *s,
                                            uint32_t entry);


/* Shared declarations. */
extern const hwaddr msm5xxx_poc_lcd_bases[MSM5XXX_POC_LCD_PORTS];
extern const TypeInfo msm5xxx_24lcxx_typeinfo;
uint64_t msm5xxx_poc_backing_read(const uint8_t *backing,
                                         hwaddr offset, unsigned size);
void msm5xxx_poc_backing_write(uint8_t *backing, hwaddr offset,
                                      uint64_t value, unsigned size);
bool msm5xxx_poc_lcd_stream_append(MSM5xxxPOCMachineState *s,
                                          uint8_t kind, uint8_t size,
                                          uint32_t address, uint32_t value,
                                          uint32_t auxiliary);
gboolean msm5xxx_poc_input_stream_flush(void *unused,
                                                GIOCondition condition,
                                                void *opaque);
void msm5xxx_poc_board_status_stream_write(MSM5xxxPOCMachineState *s,
                                                bool peer);
void msm5xxx_poc_audio_stream_status(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_audio_pcm_telemetry(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_lcd_trace_flush(void *opaque);
int msm5xxx_poc_host_input_can_read(void *opaque);
void msm5xxx_poc_host_input_read(void *opaque, const uint8_t *buf,
                                         int size);
void msm5xxx_poc_uart_console_reset(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_uart_console_ops;
char *msm5xxx_poc_get_uart_console(Object *obj, Error **errp);
void msm5xxx_poc_set_uart_console(Object *obj, const char *value,
                                        Error **errp);
char *msm5xxx_poc_get_uart_halfword_console(Object *obj, Error **errp);
void msm5xxx_poc_set_uart_halfword_console(Object *obj,
                                                 const char *value,
                                                 Error **errp);
char *msm5xxx_poc_get_uart_console_status(Object *obj, Error **errp);
bool msm5xxx_poc_watchdog_valid(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_watchdog_expire(void *opaque);
void msm5xxx_poc_watchdog_reset(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_watchdog_ops;
extern const MemoryRegionOps msm5xxx_poc_board_revision_ops;
void msm5xxx_poc_board_status_input_write(void *opaque, hwaddr offset,
                                                  uint64_t value,
                                                  unsigned size);
extern const MemoryRegionOps msm5xxx_poc_board_status_input_ops;
bool msm5xxx_poc_board_status_peer_eeprom_shared(MSM5xxxPOCMachineState *s);
extern const MemoryRegionOps msm5xxx_poc_board_status_peer_ops;
uint8_t msm5xxx_poc_ma2_fifo_flags(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_ma2_irq_update(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_ma3_gpio_irq_rex_profile_valid(
    bool c80, bool copied, uint32_t status, uint32_t enable, uint16_t mask,
    uint32_t vector, uint32_t wrapper, uint32_t handler_slot,
    uint32_t handler, uint32_t handler_size, uint32_t callback_slot,
    uint32_t callback, uint8_t banks);
void msm5xxx_poc_ma3_gpio_irq_update(MSM5xxxPOCMachineState *s);
uint64_t msm5xxx_poc_ma3_gpio_irq_read(MSM5xxxPOCMachineState *s,
                                               hwaddr offset, unsigned size);
void msm5xxx_poc_ma3_gpio_irq_write(MSM5xxxPOCMachineState *s,
                                            hwaddr offset, uint64_t value,
                                            unsigned size);
void msm5xxx_poc_ma5_irq_update(MSM5xxxPOCMachineState *s);
uint64_t msm5xxx_poc_ma5_irq_read(MSM5xxxPOCMachineState *s,
                                        hwaddr offset, unsigned size);
void msm5xxx_poc_ma5_irq_write(MSM5xxxPOCMachineState *s,
                                     hwaddr offset, uint64_t value, unsigned size);
extern const MemoryRegionOps msm5xxx_poc_ma5_trigger_ops;
extern const MemoryRegionOps msm5xxx_poc_gpio_accessory_ops;
extern const MemoryRegionOps msm5xxx_poc_board_status_halfword_ops;
uint64_t msm5xxx_poc_halfword_backing_read(MSM5xxxPOCMachineState *s,
                                                 hwaddr offset, unsigned size);
uint32_t msm5xxx_poc_matrix_wire_registers(uint32_t port0,
                                                   uint32_t port1);
void msm5xxx_poc_matrix_wire_complete_rows(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_matrix_wire_third_port_valid(
    const MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_matrix_wire_board_shared(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_matrix_wire_registers_valid(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_matrix_wire_sense(MSM5xxxPOCMachineState *s,
                                   uint16_t backing, uint16_t *result);
extern const MemoryRegionOps msm5xxx_poc_matrix_halfword_ops;
extern const MemoryRegionOps msm5xxx_poc_matrix_encoded_row_ops;
bool msm5xxx_poc_matrix_gpio_conflict(MSM5xxxPOCMachineState *s);
uint64_t msm5xxx_poc_matrix_gpio_read(void *opaque, hwaddr offset,
                                            unsigned size);
extern const MemoryRegionOps msm5xxx_poc_matrix_input_ops;
bool msm5xxx_poc_matrix_external_word_address(uint32_t address);
extern const MemoryRegionOps msm5xxx_poc_matrix_external_ops;
void msm5xxx_poc_audio_backend_callback(void *opaque, int available);
void msm5xxx_poc_audio_pcm_cancel_watch(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_audio_verification_flush(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_ma_hw_translation_log(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_ma2_audio_tick(void *opaque);
bool msm5xxx_poc_ma5_pcm_emit(void *opaque, uint64_t first_frame,
                                     const int16_t *stereo, size_t frames);
void msm5xxx_poc_ma5_audio_tick(void *opaque);
void msm5xxx_poc_ma3_audio_tick(void *opaque);
MemTxResult msm5xxx_poc_audio_opaque_read(
    void *opaque, hwaddr offset, uint64_t *value, unsigned size,
    MemTxAttrs attrs);
MemTxResult msm5xxx_poc_audio_opaque_write(
    void *opaque, hwaddr offset, uint64_t value, unsigned size,
    MemTxAttrs attrs);
extern const MemoryRegionOps msm5xxx_poc_audio_opaque_ops;
extern const MemoryRegionOps msm5xxx_poc_audio_ram_overlap_ops;
bool msm5xxx_poc_audio_write_owned(MSM5xxxPOCMachineState *s,
                                          hwaddr offset, uint64_t value,
                                          unsigned size);
bool msm5xxx_poc_audio_read_owned(MSM5xxxPOCMachineState *s,
                                         hwaddr offset, unsigned size,
                                         uint64_t *value);
extern const MemoryRegionOps msm5xxx_poc_ma2_window_ops;
bool msm5xxx_poc_arm_b_target(uint32_t word, uint32_t address,
                                    uint32_t *target);
uint32_t msm5xxx_poc_guest_u32(hwaddr address);
void msm5xxx_poc_rex_irq_schedule(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_rex_irq_tick(void *opaque);
uint16_t msm5xxx_poc_fold_gpio_ack(uint16_t backing, uint16_t value);
extern const MemoryRegionOps msm5xxx_poc_sv130_arm_ops;
extern const MemoryRegionOps msm5xxx_poc_rex_copied_arm_ops;
extern const MemoryRegionOps msm5xxx_poc_rex_irq_ops;
extern const MemoryRegionOps msm5xxx_poc_rex_irq_arm_ops;
void msm5xxx_poc_eeprom_gpio_update(MSM5xxxPOCMachineState *s);
uint64_t msm5xxx_poc_eeprom_gpio_read(void *opaque, hwaddr offset,
                                             unsigned size);
void msm5xxx_poc_eeprom_gpio_write(void *opaque, hwaddr offset,
                                          uint64_t value, unsigned size);
extern const MemoryRegionOps msm5xxx_poc_eeprom_gpio_ops;
void msm5xxx_poc_legacy_search_complete(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_legacy_search_ops;
extern const MemoryRegionOps msm5xxx_poc_legacy_pn_ops;
extern const MemoryRegionOps msm5xxx_poc_legacy_finger_ops;
extern const MemoryRegionOps msm5xxx_poc_legacy_finger_status_ops;
bool msm5xxx_poc_radio_irq_gate(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_search2_complete(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_search2_ops;
bool msm5xxx_poc_thumb_literal(MSM5xxxPOCMachineState *s,
                                       uint32_t pc, unsigned reg, uint32_t value);
void msm5xxx_poc_search1_complete(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_search1_ops;
extern const MemoryRegionOps msm5xxx_poc_fingers_ops;
extern const MemoryRegionOps msm5xxx_poc_finger_status_ops;
bool msm5xxx_poc_decoder_bl(MSM5xxxPOCMachineState *s,
                                   uint32_t pc, uint32_t *target);
bool msm5xxx_poc_decoder_sync_gate(MSM5xxxPOCMachineState *s,
                                         uint32_t *roll_mask);
void msm5xxx_poc_traffic_service_clear(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_traffic_service_addresses(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_access_response_layout(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_tx_init_cancel(MSM5xxxPOCMachineState *s);
extern const MemoryRegionOps msm5xxx_poc_tx_fifo_ops;
void msm5xxx_poc_tx_init_fire(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_tone_ops;
void msm5xxx_poc_tone_tick(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_combiner_position_ops;
void msm5xxx_poc_decoder_register_access_record(MSM5xxxPOCMachineState *s,
                                                hwaddr address, unsigned size,
                                                bool write);
extern const MemoryRegionOps msm5xxx_poc_decoder_register_ops;
void msm5xxx_poc_decoder_init_complete(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_decoder_init_ops;
bool msm5xxx_poc_legacy_low24_gate(MSM5xxxPOCMachineState *s,
                                          uint32_t entry, uint32_t *descriptor);
bool msm5xxx_poc_legacy_fifo_copy_gate(MSM5xxxPOCMachineState *s,
                                            uint32_t entry);
extern const MemoryRegionOps msm5xxx_poc_legacy_rf_ops;
void msm5xxx_poc_legacy_rf_low_edge(MSM5xxxPOCMachineState *s,
                                         uint16_t old, uint16_t value);
void msm5xxx_poc_legacy_decoder_tick(void *opaque);
void msm5xxx_poc_legacy_roll_tick(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_legacy_decoder_ops;
extern const MemoryRegionOps msm5xxx_poc_legacy_combiner_ops;
extern const MemoryRegionOps msm5xxx_poc_sbi_ops;
extern const MemoryRegionOps msm5xxx_poc_page_nor_ops;
void msm5xxx_poc_page_nor_reset(void *opaque);
void msm5xxx_poc_sbi_a00_reset(void *opaque);
uint64_t msm5xxx_poc_sbi_a80_read(void *opaque, hwaddr offset,
                                        unsigned size);
void msm5xxx_poc_sbi_a80_write(void *opaque, hwaddr offset,
                                     uint64_t value, unsigned size);
extern const MemoryRegionOps msm5xxx_poc_sbi_a00_ops;
extern const MemoryRegionOps msm5xxx_poc_sbi_a80_ops;
extern const MemoryRegionOps msm5xxx_poc_dc0_ops;
void msm5xxx_poc_lcd_trace_write(MSM5xxxPOCMachineState *s,
                                        hwaddr address, uint64_t value,
                                        unsigned size);
void msm5xxx_poc_raw_nand_controller_reset(
    MSM5xxxPOCMachineState *s);
uint64_t msm5xxx_poc_raw_nand_ready_read(
    void *opaque, hwaddr offset, unsigned size);
void msm5xxx_poc_raw_nand_ready_write(
    void *opaque, hwaddr offset, uint64_t value, unsigned size);
extern const MemoryRegionOps msm5xxx_poc_raw_nand_ready_gpio_ops;
const MemoryRegionOps *msm5xxx_poc_raw_nand_ready_ops_for(
    const MSM5xxxPOCMachineState *s);
extern const MemoryRegionOps msm5xxx_poc_raw_nand_command_ops;
extern const MemoryRegionOps msm5xxx_poc_raw_nand_address_ops;
extern const MemoryRegionOps msm5xxx_poc_raw_nand_data_ops;
bool msm5xxx_poc_audio_packet_read(MSM5xxxPOCMachineState *s,
                                         hwaddr address, unsigned size,
                                         uint64_t *value);
bool msm5xxx_poc_audio_packet_write(MSM5xxxPOCMachineState *s,
                                          hwaddr address, uint64_t value,
                                          unsigned size);
extern const MemoryRegionOps msm5xxx_poc_audio_packet_ops;
extern const MemoryRegionOps msm5xxx_poc_lcd029_ops;
char *msm5xxx_poc_get_lcd029(Object *obj, Error **errp);
void msm5xxx_poc_set_lcd029(Object *obj, const char *value, Error **errp);
extern const MemoryRegionOps msm5xxx_poc_lcd_aperture_ops;
int msm5xxx_poc_ma5_shared_lcd_port(const MSM5xxxPOCMachineState *s);
extern const MemoryRegionOps msm5xxx_poc_ma5_shared_lcd_ops;
bool msm5xxx_poc_intel_adjacent_valid(const MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_sharp_boot_block(const MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_sharp_primary_valid(const MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_amd_mapping_valid(const MSM5xxxPOCMachineState *s,
                                         uint64_t ram_size);
bool msm5xxx_poc_direct_lcd_audio_conflict(const MSM5xxxPOCMachineState *s);
void msm5xxx_poc_direct_lcd_reset(MSM5xxxPOCMachineState *s);
extern const MemoryRegionOps msm5xxx_poc_direct_lcd_ops;
extern const MemoryRegionOps msm5xxx_poc_direct_lcd_control_ops;
extern const MemoryRegionOps msm5xxx_poc_lcd_ops;
uint64_t msm5xxx_poc_read(void *opaque, hwaddr offset, unsigned size);
void msm5xxx_poc_write(void *opaque, hwaddr offset,
                              uint64_t value, unsigned size);
void msm5xxx_poc_audio_reset(void *opaque);
void msm5xxx_poc_small_nand_poison(MSM5xxxPOCMachineState *s,
                                          const char *operation);
bool msm5xxx_poc_small_nand_sync(MSM5xxxPOCMachineState *s,
                                       uint64_t now);
void msm5xxx_poc_small_nand_arm(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_small_nand_reset(void *opaque);
void msm5xxx_poc_small_nand_init(MachineState *machine,
                                       MSM5xxxPOCMachineState *s, Error **errp);
char *msm5xxx_poc_get_small_nand_state(Object *obj, Error **errp);
char *msm5xxx_poc_get_small_nand(Object *obj, Error **errp);
void msm5xxx_poc_set_small_nand(Object *obj, const char *value,
                                       Error **errp);
char *msm5xxx_poc_get_nand_part(Object *obj, Error **errp);
void msm5xxx_poc_set_nand_part(Object *obj, const char *value, Error **errp);
bool msm5xxx_poc_boot_storage_guest(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_boot_storage_hex(const char *value, uint32_t *out,
                                         unsigned count);
void msm5xxx_poc_boot_keysense_reset(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_boot_keysense_init(MachineState *machine,
                                          MSM5xxxPOCMachineState *s,
                                          Error **errp);
void msm5xxx_poc_boot_contact_init(MachineState *machine,
                                         MSM5xxxPOCMachineState *s,
                                         Error **errp);
char *msm5xxx_poc_get_boot_contact(Object *obj, Error **errp);
void msm5xxx_poc_set_boot_contact(Object *obj, const char *value,
                                        Error **errp);
char *msm5xxx_poc_get_boot_contact_state(Object *obj, Error **errp);
void msm5xxx_poc_gpio_lcd_init(MachineState *machine,
                                      MSM5xxxPOCMachineState *s, Error **errp);
char *msm5xxx_poc_get_gpio_lcd(Object *obj, Error **errp);
void msm5xxx_poc_set_gpio_lcd(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_gpio_lcd_state(Object *obj, Error **errp);
bool msm5xxx_poc_get_gpio728_raster(Object *obj, Error **errp);
void msm5xxx_poc_set_gpio728_raster(Object *obj, bool value, Error **errp);
void msm5xxx_poc_gpio728_raster_init(MachineState *machine,
                                           MSM5xxxPOCMachineState *s);
char *msm5xxx_poc_get_boot_keysense_release(Object *obj, Error **errp);
void msm5xxx_poc_set_boot_keysense_release(Object *obj, const char *value,
                                                 Error **errp);
char *msm5xxx_poc_get_boot_keysense_state(Object *obj, Error **errp);
char *msm5xxx_poc_get_spi_nv_source_geometry(Object *obj, Error **errp);
void msm5xxx_poc_set_spi_nv_source_geometry(Object *obj, const char *value,
                                                  Error **errp);
void msm5xxx_poc_spi_nv_sync(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_spi_nv_reset(void *opaque);
void msm5xxx_poc_spi_nv_init(MachineState *machine,
                                   MSM5xxxPOCMachineState *s, Error **errp);
char *msm5xxx_poc_get_spi_nv_write_ns(Object *obj, Error **errp);
void msm5xxx_poc_set_spi_nv_write_ns(Object *obj, const char *value,
                                          Error **errp);
char *msm5xxx_poc_get_spi_nv_state(Object *obj, Error **errp);
void msm5xxx_poc_protected_reset(void *opaque);
char *msm5xxx_poc_get_protected(Object *obj, Error **errp);
char *msm5xxx_poc_get_protected_stats(Object *obj, Error **errp);
void msm5xxx_poc_set_protected(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_protected_source(Object *obj, Error **errp);
void msm5xxx_poc_set_protected_source(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_protected_bank(Object *obj, Error **errp);
void msm5xxx_poc_set_protected_bank(Object *obj, const char *value,
                                           Error **errp);
void msm5xxx_poc_protected_realize(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_ram_reserved_valid(MSM5xxxPOCMachineState *s);
char *msm5xxx_poc_get_whole_primary_x16(Object *obj, Error **errp);
void msm5xxx_poc_set_whole_primary_x16(Object *obj, const char *value,
                                             Error **errp);
bool msm5xxx_poc_configure_whole_primary(MSM5xxxPOCMachineState *s,
                                               Error **errp);
bool msm5xxx_poc_external_uart_configuration_valid(
    MSM5xxxPOCMachineState *s);
extern const MemoryRegionOps msm5xxx_poc_external_uart_ops;
extern const MemoryRegionOps msm5xxx_poc_indexed_18_ops;
void msm5xxx_poc_indexed_18_reset(void *opaque);
void msm5xxx_poc_external_lcd_18_window_reset(void *opaque);
void msm5xxx_poc_external_lcd_register_reset(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_external_lcd_18_window_ops;
extern const MemoryRegionOps msm5xxx_poc_external_lcd_ops;
uint64_t msm5xxx_poc_gpio_input_merge(MSM5xxxPOCMachineState *s,
                                              hwaddr address, uint64_t value,
                                              unsigned size);
void msm5xxx_poc_gpio_pmic_serial_reset(void *opaque);
void msm5xxx_poc_pmic_control_init(MachineState *machine,
                                         MSM5xxxPOCMachineState *s);
char *msm5xxx_poc_get_pmic_control(Object *obj, Error **errp);
void msm5xxx_poc_set_pmic_control(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_pmic_control_state(Object *obj, Error **errp);
uint64_t msm5xxx_poc_gpio_bank_read(void *opaque, hwaddr offset,
                                           unsigned size);
void msm5xxx_poc_gpio_bank_write(void *opaque, hwaddr offset,
                                        uint64_t value, unsigned size);
extern const MemoryRegionOps msm5xxx_poc_gpio_bank_ops;
extern const MemoryRegionOps msm5xxx_poc_experimental_status_ops;
void msm5xxx_poc_boot_events_irq(MSM5xxxPOCMachineState *s);
uint64_t msm5xxx_poc_boot_rex_ticks(void);
void msm5xxx_poc_boot_rex_expired(void *opaque);
void msm5xxx_poc_boot_rex_schedule(MSM5xxxPOCMachineState *s,
                                          uint32_t value);
void msm5xxx_poc_boot_legacy_reset(void *opaque);
void msm5xxx_poc_boot_legacy_init(MachineState *machine,
                                         MSM5xxxPOCMachineState *s);
void msm5xxx_poc_boot_legacy_map_reset(void *opaque);
void msm5xxx_poc_boot_legacy_map_init(MachineState *machine,
                                             MSM5xxxPOCMachineState *s);
void msm5xxx_poc_mdsp_reset(void *opaque);
void msm5xxx_poc_mdsp_init(MachineState *machine,
                                  MSM5xxxPOCMachineState *s);
extern const MemoryRegionOps msm5xxx_poc_boot_events_ops;
extern const MemoryRegionOps msm5xxx_poc_boot_presence_ops;
extern const MemoryRegionOps msm5xxx_poc_boot_lcd_ops;
extern const MemoryRegionOps msm5xxx_poc_boot_video_ops;
void msm5xxx_poc_boot_nand_reset(void *opaque);
char *msm5xxx_poc_get_mdsp_master(Object *obj, Error **errp);
void msm5xxx_poc_set_mdsp_master(Object *obj, const char *value,
                                        Error **errp);
char *msm5xxx_poc_get_boot_control_windows(Object *obj, Error **errp);
void msm5xxx_poc_set_boot_control_windows(Object *obj, const char *value,
                                          Error **errp);
char *msm5xxx_poc_get_a80_timer_stats(Object *obj, Error **errp);
extern const MemoryRegionOps msm5xxx_poc_boot_keys_ops;
void msm5xxx_poc_boot_control_init(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_boot_nand_init(MachineState *machine,
                                       MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_external_lcd_18_data_configuration_valid(
    MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_matrix_wires_conflict(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_matrix_wire_board_status_descriptor_valid(
    MSM5xxxPOCMachineState *s, uint64_t ram_start, uint64_t ram_end);
bool msm5xxx_poc_matrix_encoded_conflict(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_init(MachineState *machine);
uint32_t msm5xxx_poc_upper_nor_base(const MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_get_sbi(Object *obj, Error **errp);
bool msm5xxx_poc_get_audio_pcm(Object *obj, Error **errp);
bool msm5xxx_poc_get_tone(Object *obj, Error **errp);
void msm5xxx_poc_set_tone(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_tone_log(Object *obj, Error **errp);
void msm5xxx_poc_set_tone_log(Object *obj, bool value, Error **errp);
void msm5xxx_poc_set_audio_pcm(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_ma5_pcm_output(Object *obj, Error **errp);
void msm5xxx_poc_set_ma5_pcm_output(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_audio_readback(Object *obj, Error **errp);
void msm5xxx_poc_set_audio_readback(Object *obj, bool value, Error **errp);
char *msm5xxx_poc_get_ma5_byte_ns(Object *obj, Error **errp);
void msm5xxx_poc_set_ma5_byte_ns(Object *obj, const char *value,
                                       Error **errp);
char *msm5xxx_poc_get_ma5_clki_hz(Object *obj, Error **errp);
void msm5xxx_poc_set_ma5_clki_hz(Object *obj, const char *value,
                                      Error **errp);
char *msm5xxx_poc_get_ma5_target_rate_hz(Object *obj, Error **errp);
void msm5xxx_poc_set_ma5_target_rate_hz(Object *obj, const char *value,
                                               Error **errp);
char *msm5xxx_poc_get_ma5_irq_route(Object *obj, Error **errp);
void msm5xxx_poc_set_ma5_irq_route(Object *obj, const char *value,
                                         Error **errp);
char *msm5xxx_poc_get_ma3_gpio_irq(Object *obj, Error **errp);
void msm5xxx_poc_set_ma3_gpio_irq(Object *obj, const char *value,
                                          Error **errp);
void msm5xxx_poc_set_audio_packet_sequence(Object *obj, bool value,
                                                Error **errp);
bool msm5xxx_poc_get_audio_packet_clear_pulse(Object *obj, Error **errp);
void msm5xxx_poc_set_audio_packet_clear_pulse(Object *obj, bool value,
                                                   Error **errp);
bool msm5xxx_poc_get_sbi_a00(Object *obj, Error **errp);
void msm5xxx_poc_set_sbi_a00(Object *obj, bool value, Error **errp);
void msm5xxx_poc_set_sbi(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_direct_lcd(Object *obj, Error **errp);
void msm5xxx_poc_set_direct_lcd(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_upper_x8_nor(Object *obj, Error **errp);
void msm5xxx_poc_set_upper_x8_nor(Object *obj, bool value,
                                         Error **errp);
char *msm5xxx_poc_get_upper_nor_base(Object *obj, Error **errp);
void msm5xxx_poc_set_upper_nor_base(Object *obj, const char *value,
                                           Error **errp);
bool msm5xxx_poc_get_upper_x16_nor(Object *obj, Error **errp);
void msm5xxx_poc_set_upper_x16_nor(Object *obj, bool value,
                                          Error **errp);
bool msm5xxx_poc_get_display_native(Object *obj, Error **errp);
void msm5xxx_poc_set_display_native(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_lcd_trace(Object *obj, Error **errp);
void msm5xxx_poc_set_lcd_trace(Object *obj, bool value, Error **errp);
char *msm5xxx_poc_get_lcd_trace_chardev(Object *obj, Error **errp);
void msm5xxx_poc_set_lcd_trace_chardev(Object *obj, const char *value,
                                               Error **errp);
char *msm5xxx_poc_get_input_chardev(Object *obj, Error **errp);
void msm5xxx_poc_set_input_chardev(Object *obj, const char *value,
                                           Error **errp);
char *msm5xxx_poc_get_audio_stream_chardev(Object *obj, Error **errp);
void msm5xxx_poc_set_audio_stream_chardev(Object *obj,
                                                  const char *value,
                                                  Error **errp);
char *msm5xxx_poc_get_fujitsu_x16_nor(Object *obj, Error **errp);
char *msm5xxx_poc_get_primary_x16_nor(Object *obj, Error **errp);
char *msm5xxx_poc_get_record_x16_nor(Object *obj, Error **errp);
char *msm5xxx_poc_get_intel_x16_nor(Object *obj, Error **errp);
char *msm5xxx_poc_get_amd_x16_nor(Object *obj, Error **errp);
char *msm5xxx_poc_get_mapped_primary_x16_nor(Object *obj,
                                                     Error **errp);
char *msm5xxx_poc_get_matrix_input(Object *obj, Error **errp);
char *msm5xxx_poc_get_board_status_input(Object *obj, Error **errp);
char *msm5xxx_poc_get_board_status_peer(Object *obj, Error **errp);
void msm5xxx_poc_set_board_status_peer(Object *obj, const char *value,
                                             Error **errp);
char *msm5xxx_poc_get_board_revision(Object *obj, Error **errp);
void msm5xxx_poc_set_board_revision(Object *obj, const char *value,
                                            Error **errp);
void msm5xxx_poc_set_board_status_input(Object *obj, const char *value,
                                                Error **errp);
char *msm5xxx_poc_get_board_status_descriptor(Object *obj, Error **errp);
void msm5xxx_poc_set_board_status_descriptor(Object *obj,
                                                      const char *value,
                                                      Error **errp);
char *msm5xxx_poc_get_audio_aperture(Object *obj, Error **errp);
void msm5xxx_poc_set_audio_aperture(Object *obj, const char *value,
                                            Error **errp);
char *msm5xxx_poc_get_audio_irq_route(Object *obj, Error **errp);
void msm5xxx_poc_set_audio_irq_route(Object *obj, const char *value,
                                            Error **errp);
void msm5xxx_poc_set_matrix_input(Object *obj, const char *value,
                                          Error **errp);
char *msm5xxx_poc_get_matrix_halfword(Object *obj, Error **errp);
char *msm5xxx_poc_get_matrix_halfword_wires(Object *obj, Error **errp);
char *msm5xxx_poc_get_matrix_halfword_five_wires(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_halfword(Object *obj, const char *value,
                                             Error **errp);
char *msm5xxx_poc_get_matrix_third_port(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_third_port(Object *obj, const char *value,
                                              Error **errp);
char *msm5xxx_poc_get_matrix_key_irq(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_key_irq(Object *obj, const char *value,
                                           Error **errp);
char *msm5xxx_poc_get_matrix_halfword_wire_registers(Object *obj,
                                                         Error **errp);
void msm5xxx_poc_set_matrix_halfword_wire_registers(Object *obj,
    const char *value, Error **errp);
void msm5xxx_poc_set_matrix_halfword_wires(Object *obj,
    const char *value, Error **errp);
void msm5xxx_poc_set_matrix_halfword_five_wires(Object *obj,
    const char *value, Error **errp);
char *msm5xxx_poc_get_matrix_encoded_ports(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_encoded_ports(Object *obj,
                                                  const char *value,
                                                  Error **errp);
char *msm5xxx_poc_get_matrix_contact_input(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_contact_input(Object *obj,
                                                       const char *value,
                                                       Error **errp);
char *msm5xxx_poc_get_matrix_external_wires(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_external_wires(Object *obj,
                                                  const char *value,
                                                  Error **errp);
char *msm5xxx_poc_get_matrix_gpio(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_gpio(Object *obj, const char *value,
                                       Error **errp);
char *msm5xxx_poc_get_matrix_gpio_five_senses(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_gpio_five_senses(Object *obj, const char *value,
                                             Error **errp);
void msm5xxx_poc_set_fujitsu_x16_nor(Object *obj, const char *value,
                                             Error **errp);
void msm5xxx_poc_set_primary_x16_nor(Object *obj, const char *value,
                                             Error **errp);
void msm5xxx_poc_set_record_x16_nor(Object *obj, const char *value,
                                            Error **errp);
void msm5xxx_poc_set_intel_x16_nor(Object *obj, const char *value,
                                           Error **errp);
char *msm5xxx_poc_get_intel_adjacent_nv(Object *obj, Error **errp);
void msm5xxx_poc_set_intel_adjacent_nv(Object *obj, const char *value,
                                             Error **errp);
char *msm5xxx_poc_get_intel_adjacent_nv16(Object *obj, Error **errp);
void msm5xxx_poc_set_intel_adjacent_nv16(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_sharp_primary_nv(Object *obj, Error **errp);
void msm5xxx_poc_set_sharp_primary_nv(Object *obj, const char *value, Error **errp);
bool msm5xxx_poc_get_amd_adjacent_nv(Object *obj, Error **errp);
void msm5xxx_poc_set_amd_adjacent_nv(Object *obj, bool value, Error **errp);
void msm5xxx_poc_set_amd_x16_nor(Object *obj, const char *value,
                                         Error **errp);
void msm5xxx_poc_set_mapped_primary_x16_nor(Object *obj,
                                                    const char *value,
                                                    Error **errp);
char *msm5xxx_poc_get_rex_irq(Object *obj, Error **errp);
void msm5xxx_poc_set_rex_irq(Object *obj, const char *value,
                                     Error **errp);
char *msm5xxx_poc_get_rex_static_c80(Object *obj, Error **errp);
void msm5xxx_poc_set_rex_static_c80(Object *obj, const char *value,
                                            Error **errp);
char *msm5xxx_poc_get_rex_sv130(Object *obj, Error **errp);
void msm5xxx_poc_set_rex_sv130(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_rex_copied_c80(Object *obj, Error **errp);
void msm5xxx_poc_set_rex_copied_c80(Object *obj, const char *value,
                                          Error **errp);
char *msm5xxx_poc_get_raw_nand_main(Object *obj, Error **errp);
void msm5xxx_poc_set_raw_nand_main(Object *obj, const char *value,
                                           Error **errp);
char *msm5xxx_poc_get_raw_nand_ready(Object *obj, Error **errp);
void msm5xxx_poc_set_raw_nand_ready(Object *obj, const char *value,
                                         Error **errp);
char *msm5xxx_poc_get_eeprom_gpio(Object *obj, Error **errp);
void msm5xxx_poc_set_eeprom_gpio(Object *obj, const char *value,
                                         Error **errp);
void msm5xxx_poc_get_watchdog_register(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp);
void msm5xxx_poc_set_watchdog_register(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp);
void msm5xxx_poc_get_watchdog_mask(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp);
void msm5xxx_poc_set_watchdog_mask(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp);
void msm5xxx_poc_get_watchdog_timeout_ms(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp);
void msm5xxx_poc_set_watchdog_timeout_ms(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp);
char *msm5xxx_poc_get_sbi_battery_input(Object *obj, Error **errp);
void msm5xxx_poc_set_sbi_battery_input(Object *obj, const char *value,
                                            Error **errp);
void msm5xxx_poc_get_board_adc_value(Object *obj, Visitor *v,
                                             const char *name, void *opaque,
                                             Error **errp);
void msm5xxx_poc_set_board_adc_value(Object *obj, Visitor *v,
                                             const char *name, void *opaque,
                                             Error **errp);
void msm5xxx_poc_set_dc0_board_adc_value(Object *obj, Visitor *v,
                                                 const char *name,
                                                 void *opaque, Error **errp);
void msm5xxx_poc_get_dc0_battery_mux(Object *obj, Visitor *v,
                                                 const char *name,
                                                 void *opaque, Error **errp);
void msm5xxx_poc_set_dc0_battery_mux(Object *obj, Visitor *v,
                                                 const char *name,
                                                 void *opaque, Error **errp);
char *msm5xxx_poc_get_memory_profile(Object *obj, Error **errp);
void msm5xxx_poc_set_memory_profile(Object *obj, const char *value,
                                            Error **errp);
char *msm5xxx_poc_get_ram_reserved(Object *obj, Error **errp);
void msm5xxx_poc_set_ram_reserved(Object *obj, const char *value,
                                         Error **errp);
char *msm5xxx_poc_get_searcher_register_inputs(Object *obj, Error **errp);
void msm5xxx_poc_set_searcher_register_inputs(Object *obj, const char *value,
                                               Error **errp);
bool msm5xxx_poc_get_access_response_probe(Object *obj, Error **errp);
void msm5xxx_poc_set_access_response_probe(Object *obj, bool value,
                                                 Error **errp);
char *msm5xxx_poc_get_access_assignment_code(Object *obj, Error **errp);
void msm5xxx_poc_set_access_assignment_code(Object *obj, const char *value,
                                                  Error **errp);
char *msm5xxx_poc_get_tx_init_probe(Object *obj, Error **errp);
void msm5xxx_poc_set_tx_init_probe(Object *obj, const char *value,
                                        Error **errp);
char *msm5xxx_poc_get_decoder_init_probe(Object *obj, Error **errp);
void msm5xxx_poc_set_decoder_init_probe(Object *obj, const char *value,
                                        Error **errp);
char *msm5xxx_poc_get_decoder_sync_source(Object *obj, Error **errp);
void msm5xxx_poc_set_decoder_sync_source(Object *obj, const char *value,
                                               Error **errp);
char *msm5xxx_poc_get_decoder_paging_source(Object *obj, Error **errp);
void msm5xxx_poc_set_decoder_paging_source(Object *obj, const char *value,
                                                 Error **errp);
char *msm5xxx_poc_get_decoder_traffic_source(Object *obj, Error **errp);
void msm5xxx_poc_set_decoder_traffic_source(Object *obj, const char *value,
                                                 Error **errp);
char *msm5xxx_poc_get_decoder_traffic_frame(Object *obj, Error **errp);
void msm5xxx_poc_set_decoder_traffic_frame(Object *obj, const char *value,
                                                Error **errp);
void msm5xxx_poc_set_decoder_traffic_response(Object *obj, const char *value,
                                                   Error **errp);
char *msm5xxx_poc_get_traffic_service_source(Object *obj, Error **errp);
void msm5xxx_poc_set_traffic_service_source(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_virtual_service(Object *obj, Error **errp);
void msm5xxx_poc_set_virtual_service(Object *obj, const char *value,
                                             Error **errp);
char *msm5xxx_poc_get_legacy_cdma(Object *obj, Error **errp);
void msm5xxx_poc_set_legacy_cdma(Object *obj, const char *value,
                                        Error **errp);
char *msm5xxx_poc_get_legacy_search(Object *obj, Error **errp);
void msm5xxx_poc_set_legacy_search(Object *obj, const char *value,
                                          Error **errp);
char *msm5xxx_poc_get_legacy_profile(Object *obj, Error **errp);
void msm5xxx_poc_set_legacy_profile(Object *obj, const char *value,
                                           Error **errp);
char *msm5xxx_poc_get_legacy_decoder(Object *obj, Error **errp);
void msm5xxx_poc_set_legacy_decoder(Object *obj, const char *value,
                                            Error **errp);
char *msm5xxx_poc_get_gpio_input_edge_irq(Object *obj, Error **errp);
void msm5xxx_poc_set_gpio_input_edge_irq(Object *obj, const char *value,
                                           Error **errp);
char *get_verification_pause(Object *obj, Error **errp);
void set_verification_pause(Object *obj, const char *value, Error **errp);
char *get_verification_lcd_pending(Object *obj, Error **errp);
char *msm5xxx_poc_get_searcher_register_access_summary(Object *obj,
                                                       Error **errp);
char *msm5xxx_poc_get_decoder_register_access_summary(Object *obj,
                                                      Error **errp);
void msm5xxx_poc_machine_class_init(ObjectClass *oc, const void *data);
bool msm5xxx_poc_ma3_ram_overlap_profile_valid(
    const MSM5xxxPOCMachineState *s, uint64_t ram_size);
bool msm5xxx_poc_get_audio_packet_sequence(Object *obj, Error **errp);
hwaddr msm5xxx_poc_dmd_program_port_address(MSM5xxxPOCMachineState *s,
                                             unsigned index);
void msm5xxx_poc_dmd_program_reset(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_dmd_program_ops;
void msm5xxx_poc_dmd_5500_complete(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_dmd_5500_start_ops;
extern const MemoryRegionOps msm5xxx_poc_dmd_5500_completion_ops;
extern const MemoryRegionOps msm5xxx_poc_dmd_5500_status_ops;
bool msm5xxx_poc_get_dmd_programming(Object *obj, Error **errp);
void msm5xxx_poc_set_dmd_programming(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_dmd_program_readback_760(Object *obj, Error **errp);
void msm5xxx_poc_set_dmd_program_readback_760(Object *obj, bool value,
                                               Error **errp);
bool msm5xxx_poc_get_dmd_5500_device(Object *obj, Error **errp);
void msm5xxx_poc_set_dmd_5500_device(Object *obj, bool value, Error **errp);
void msm5xxx_poc_get_dc0_board_adc_value(Object *obj, Visitor *v,
                                                 const char *name,
                                                 void *opaque, Error **errp);
char *msm5xxx_poc_get_dinor_part(Object *obj, Error **errp);
void msm5xxx_poc_set_dinor_part(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_matrix_halfword_wire_sites(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_halfword_wire_sites(Object *obj, const char *value, Error **errp);
bool msm5xxx_poc_get_searcher_register_model(Object *obj, Error **errp);
void msm5xxx_poc_set_searcher_register_model(Object *obj, bool value,
                                             Error **errp);
bool msm5xxx_poc_get_decoder_register_model(Object *obj, Error **errp);
void msm5xxx_poc_set_decoder_register_model(Object *obj, bool value,
                                            Error **errp);

void msm5xxx_poc_a80_sync(MSM5xxxPOCMachineState *s);

#endif
