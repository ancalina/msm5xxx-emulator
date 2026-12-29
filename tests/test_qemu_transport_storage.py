from test_qemu_input_transport import *


class QEMUInputTransportTests(InputProfile, unittest.TestCase):
    def test_gefs_writers_distinguish_banked_and_primary_only_access(self):
        detect = device_domain('storage.rules').gefs_x16_command_set
        for path, expected in (
            ("SCH-E110.bin", "amd"), ("SCH-E150.bin", "amd"), ("SCH-E510.bin", "amd"),
            ("LG-KH5000.bin", "intel"), ("SCH-E200.bin", "intel"),
            ("SPH-E3900.bin", None), ("SPH-V5100.bin", None),
        ):
            with self.subTest(path=path):
                self.assertEqual(detect(firmware_path(path).read_bytes()), expected)

    def test_status_register_programmer_requires_linked_x16_descriptor(self):
        detect = device_domain('storage.rules').gefs_x16_command_set
        image = bytearray(512)
        image.extend(b"\x0b$USER_DIRS\0")
        struct.pack_into("<5I7I", image, 0, 0xb400b0, 0, 1, 0, 0x80000, *range(0x81, 0x9d, 4))
        writer = 0x88
        # Program via r4, poll bit 7 of the status, then restore read-array.
        struct.pack_into("<3H", image, writer, 0x2140, 0x8021, 0x8025)
        struct.pack_into("<10H", image, writer + 14, 0xf000, 0xf820, 0x8820, 0x0a01,
                         0xd3fa, 0x231a, 0x4018, 0xd002, 0x20ff, 0x8020)
        self.assertEqual(detect(bytes(image)), "intel")
        for at in (0x1c, writer + 4, writer + 18, writer + 32):
            bad = image.copy()
            bad[at] ^= 1
            self.assertIsNone(detect(bytes(bad)))

    def test_adjacent_amd_secondary_nor_requires_closed_class(self) -> None:
        config = SimpleNamespace(
            chipset="MSM5500",
            load_address=0,
            flash_size=0x800000,
            secondary_flash_address=0x800000,
            secondary_flash_size=0x800000,
            ram_base=0x1000000,
            flash_id_value=0x227E0001,
        )
        root = b"\x0b$USER_DIRS\0"
        # Subtract r4 (bank), halve the offset, unlock through r4-relative
        # pointers and program the indexed halfword on that same bank.
        writer = struct.pack("<12H", 0x1b18, 0x0847, 0x22aa, 0x1820, 0x8142,
                             0x2255, 0x1861, 0x828a, 0x22a0, 0x8142, 0x0078, 0x5225)
        image = writer + root
        self.assertIsNone(MODULE.adjacent_amd_x16_flash_ids(config, b"fsd_amd.c\0" + root))
        self.assertIsNone(MODULE.adjacent_amd_x16_flash_ids(config, writer))
        for at in (0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20):
            changed = bytearray(image)
            changed[at] ^= 1
            self.assertIsNone(MODULE.adjacent_amd_x16_flash_ids(config, bytes(changed)))
        primary = struct.pack("<6H", 0x22aa, 0x8142, 0x2255, 0x828a, 0x22a0, 0x8142)
        self.assertIsNone(MODULE.adjacent_amd_x16_flash_ids(config, primary + root))
        clobber = writer[:6] + struct.pack("<H", 0x2200) + writer[6:]
        self.assertIsNone(MODULE.adjacent_amd_x16_flash_ids(config, clobber + root))
        self.assertEqual(
            MODULE.adjacent_amd_x16_flash_ids(config, image),
            (0x0001, 0x227E),
        )
        for field, value in (
                ("chipset", "MSM5100"),
                ("secondary_flash_address", 0x900000),
                ("ram_base", 0x1100000),
                ("flash_id_value", 0x22500001)):
            rejected = SimpleNamespace(**vars(config))
            setattr(rejected, field, value)
            self.assertIsNone(
                MODULE.adjacent_amd_x16_flash_ids(rejected, image)
            )
        self.assertIsNone(MODULE.adjacent_amd_x16_flash_ids(
            config, b"\x0b$USER_DIRS\0",
        ))
        self.assertIsNone(MODULE.adjacent_amd_x16_flash_ids(
            config, b"fsd_amd.c\0",
        ))
        exact = SimpleNamespace(**vars(config))
        exact.chipset = "MSM5100"
        profile = (0x800000, 0x800000, 0x0001, 0x227E)
        function_globals = MODULE.adjacent_amd_x16_flash_ids.__globals__
        with mock.patch.dict(function_globals, {
                "find_adjacent_amd_x16_nor": mock.Mock(return_value=profile),
        }):
            self.assertEqual(
                MODULE.adjacent_amd_x16_flash_ids(exact, b"firmware"),
                (0x0001, 0x227E),
            )
        with mock.patch.dict(function_globals, {
                "find_adjacent_amd_x16_nor": mock.Mock(return_value=None),
        }):
            self.assertIsNone(
                MODULE.adjacent_amd_x16_flash_ids(exact, b"firmware")
            )


    def test_qemu_detector_image_matches_canonical_normalization(self) -> None:
        header = b"dump-header"
        flash_size = ram_image_offset = 0x80000
        ram_base, ram_image_size = 0x01000000, 0x100
        image = bytearray(b"\xff" * (flash_size + ram_image_size))
        struct.pack_into("<I", image, 0, 0xEA000006)
        for index in range(1, 8):
            target = 0x4000 + index * 4
            displacement = (target - (index * 4 + 8)) // 4
            struct.pack_into(
                "<I", image, index * 4,
                0xEA000000 | (displacement & 0xFFFFFF),
            )
        boot_table_loop = snippet("test_qemu_input_transport", "detector_normalization_code")
        image[0x11C:0x11C + len(boot_table_loop)] = boot_table_loop
        struct.pack_into("<I", image, 0x1D8, 0x1158)
        struct.pack_into(
            "<8I", image, 0x1158,
            0x048000A0, 6, 0x03000738, 0x1F,
            0x0300073C, 0x2001, 0, 0,
        )
        for index in range(8):
            struct.pack_into("<I", image, 0x4000 + index * 4, 0xEA000000)

        probe, entry = 0x800, 0x2000
        sectors = 71 * [0x1000]
        descriptor, name = entry + 0x124, entry + 0x15C
        image[probe:probe + len(PRIMARY_FLASH_PROBE_SIGNATURE)] = (
            PRIMARY_FLASH_PROBE_SIGNATURE
        )
        struct.pack_into(
            "<3I", image, probe + len(PRIMARY_FLASH_PROBE_SIGNATURE),
            descriptor - 0x24, ram_base + 0x10, ram_base + 0x20,
        )
        struct.pack_into("<2I", image, entry, name, len(sectors))
        struct.pack_into(f"<{len(sectors)}I", image, entry + 8, *sectors)
        struct.pack_into(
            "<14I", image, descriptor,
            0x00840098, 0, 1, 0, sum(sectors) // 2,
            *[0x301 + index * 0x20 for index in range(9)],
        )
        image[name:name + 8] = b"NOR X16\0"
        struct.pack_into("<I", image, ram_image_offset + 0x10, 0x10000)
        struct.pack_into("<2I", image, ram_image_offset + 0x20, entry, 0)

        sparse = bytes(image[:0x1000] + image[0x1020:])
        normalized = MODULE.detector_firmware_image(header + sparse, len(header))
        self.assertEqual(normalized, bytes(image))
        self.assertEqual(
            MODULE.primary_probe_x16_nor_profile(
                normalized, probe, 0, flash_size, 0, ram_base,
                ram_image_offset, ram_image_size,
            ),
            ((0x10000, sum(sectors), ((71, 0x1000),), 0x98, 0x84), None),
        )
        with self.assertRaisesRegex(ValueError, "image offset"):
            MODULE.detector_firmware_image(header + sparse, len(header + sparse))


    def test_upper_nor_accepts_only_the_detector_range(self) -> None:
        disabled = SimpleNamespace(upper_flash_address=None,
                                   upper_flash_size=0)
        accepted = SimpleNamespace(upper_flash_address=0x02800000,
                                   upper_flash_size=0x00800000)
        self.assertFalse(MODULE.qemu_upper_nor_enabled(disabled))
        self.assertTrue(MODULE.qemu_upper_nor_enabled(accepted))
        for changed in (
                SimpleNamespace(upper_flash_address=0x02801000,
                                upper_flash_size=0x00800000),
                SimpleNamespace(upper_flash_address=0x02800000,
                                upper_flash_size=0x00400000)):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                MODULE.qemu_upper_nor_enabled(changed)


    def test_raw_nand_main_profile_requires_the_complete_closed_shape(
            self) -> None:
        image = bytearray(b"\xff" * 0x800)
        for site in (0x100, 0x300):
            image[site:site + len(MODULE.RAW_NAND_STATUS_SIGNATURE)] = (
                MODULE.RAW_NAND_STATUS_SIGNATURE
            )
            reset = site + 0x30
            image[reset:reset + len(MODULE.RAW_NAND_RESET_SIGNATURE)] = (
                MODULE.RAW_NAND_RESET_SIGNATURE
            )
            image[site + 0x50:site + 0x54] = bytes.fromhex("29210905")
        for position in (0x500, 0x520):
            image[position:position + len(MODULE.RAW_NAND_PAGE_SIGNATURE)] = (
                MODULE.RAW_NAND_PAGE_SIGNATURE
            )
        image[0x600:0x606] = MODULE.RAW_NAND_BLOCK_PREFIX
        image[0x60A:0x614] = MODULE.RAW_NAND_BLOCK_SUFFIX
        image[0x680:0x684] = MODULE.RAW_NAND_X16_PREFIX
        image[0x688:0x68C] = MODULE.RAW_NAND_X16_TRANSFER
        config = SimpleNamespace(
            nand_enabled=True, flash_size=0x800000, nand_data_size=0x800000,
            nand_page_size=0x200, nand_pages_per_block=0x20,
            nand_bus_width=2, upper_flash_address=None,
        )

        self.assertEqual(MODULE.qemu_raw_nand_main_profile(image, config), (
            (0x02800000, 0x02900000, 0x02A00000,
             0x800000, 0x200, 0x20, 2),
            None,
        ))
        image[0x100] ^= 1
        image[0x300] ^= 1
        self.assertEqual(
            MODULE.qemu_raw_nand_main_profile(image, config),
            (None, "incomplete-status-reset-shape"),
        )

        low_image = bytearray(b"\xff" * 0x1000)
        from msm5xxx_emulator.detection.registry import device_domain
        low_port_nand = device_domain('storage.low_port_nand')
        for position, signature in zip(
                (0x100, 0x200, 0x300, 0x500, 0x700),
                (low_port_nand.RAW_NAND_LOW_PORT_RESET_SIGNATURE,
                 low_port_nand.RAW_NAND_LOW_PORT_STATUS_SIGNATURE,
                 low_port_nand.RAW_NAND_LOW_PORT_READ_SIGNATURE,
                 low_port_nand.RAW_NAND_LOW_PORT_ERASE_SIGNATURE,
                 low_port_nand.RAW_NAND_LOW_PORT_PROGRAM_SIGNATURE)):
            low_image[position:position + len(signature)] = signature
        self.assertEqual(MODULE.qemu_raw_nand_main_profile(low_image, config), (
            (0x00800000, 0x00900000, 0x00A00000,
             0x800000, 0x200, 0x20, 2),
            None,
        ))
        low_image[0x500] ^= 1
        self.assertEqual(
            MODULE.qemu_raw_nand_main_profile(low_image, config),
            (None, "incomplete-status-reset-shape"),
        )


    def test_raw_nand_main_backend_is_named_and_non_orphaned(self) -> None:
        machine = read_native_source(NATIVE / "msm5xxx-poc.c")
        start = machine.index(
            "s->raw_nand_blk = blk_by_name(MSM5XXX_POC_RAW_NAND_DRIVE)"
        )
        end = machine.index("if (s->eeprom_gpio_enabled) {", start)
        raw_nand_init = machine[start:end]

        self.assertIn(
            "blk_by_name(MSM5XXX_POC_RAW_NAND_DRIVE)", raw_nand_init,
        )
        self.assertNotIn("drive_get(IF_MTD", raw_nand_init)
        self.assertNotIn("msm5xxx_poc_raw_nand_set_ready", machine)
        transport = TRANSPORT_SOURCE.read_text()
        self.assertIn(
            '"id=msm5xxx-raw-nand-main"', transport,
        )
        self.assertNotIn(
            'f"file={raw_nand_state},if=mtd', transport,
        )
        setter_start = machine.index("static void msm5xxx_poc_set_raw_nand_main")
        setter_end = machine.index("static char *msm5xxx_poc_get_eeprom_gpio",
                                   setter_start)
        setter = machine[setter_start:setter_end]
        for name in ("DATA", "ADDRESS", "COMMAND"):
            self.assertIn(
                f"MSM5XXX_POC_RAW_NAND_LOW_PORT_{name}_BASE", setter,
            )


    def test_eeprom_gpio_reset_preserves_shared_msm_backing(self) -> None:
        machine = read_native_source(NATIVE / "msm5xxx-poc.c")
        reset = machine[machine.index("static void msm5xxx_poc_reset"):
                        machine.index("static void msm5xxx_poc_init")]

        seed = reset.index("msm[0x72c] = 0x14;")
        copy = reset.index("memcpy(s->eeprom_gpio_backing,", seed)
        self.assertIn(
            "msm + s->eeprom_gpio_base - MSM5XXX_POC_MSM_BASE",
            reset[copy:copy + 240],
        )
        self.assertGreater(
            reset.index("msm5xxx_poc_eeprom_gpio_update(s);", copy), copy,
        )


    def test_mapped_primary_nor_persists_upper_bank_and_aliases_intel(self) -> None:
        machine = read_native_source(NATIVE / "msm5xxx-poc.c")
        transport = TRANSPORT_SOURCE.read_text()

        self.assertIn("mapped-primary-x16-nor-upper", machine)
        self.assertIn("intel_x16_nor_data_alias", machine)
        self.assertIn("mapped-primary-x16-upper.raw", transport)
        self.assertIn("pflash_unit += 2", transport)


    def test_primary_nor_honors_suspend_write_descriptor_option(self) -> None:
        machine = read_native_source(NATIVE / "msm5xxx-poc.c")
        transport = TRANSPORT_SOURCE.read_text()
        start = machine.index("    if (s->primary_x16_nor_enabled) {")
        end = machine.index("    if (s->record_x16_nor_enabled) {", start)
        primary_init = machine[start:end]
        self.assertIn(
            'qdev_prop_set_bit(dev, "write-while-suspended", true);',
            primary_init,
        )
        self.assertIn(
            "if (s->primary_x16_write_while_suspended && !cfi01) {", primary_init,
        )
        self.assertIn(
            'object_class_property_add_bool(\n'
            '        oc, "primary-x16-write-while-suspended",',
            machine,
        )
        projection = device_domain('storage.native_projection')
        plain = projection.primary_fragment(0x100000, 0x200000, 0x10000, 1, 2, None)
        suspended = projection.primary_fragment(0x100000, 0x200000, 0x10000, 1, 2, ((32, 0x10000),))
        self.assertNotIn('primary-x16-write-while-suspended=on', plain)
        self.assertTrue(suspended.endswith(':20:10000,primary-x16-write-while-suspended=on'))
        self.assertEqual(suspended.count('primary-x16-write-while-suspended=on'), 1)


    def test_record_nor_is_descriptor_gated_and_identity_fail_closed(self) -> None:
        machine = read_native_source(NATIVE / "msm5xxx-poc.c")
        transport = TRANSPORT_SOURCE.read_text()
        start = machine.index("    if (s->record_x16_nor_enabled) {")
        start = machine.index("    if (s->record_x16_nor_enabled) {", start + 1)
        end = machine.index(
            "    if (s->mapped_primary_x16_nor_enabled) {", start
        )
        record_init = machine[start:end]

        self.assertIn('"record-x16-nor"', machine)
        self.assertIn("TYPE_PFLASH_CFI02", record_init)
        self.assertEqual(record_init.count("UINT16_MAX"), 2)
        self.assertIn('"id0", s->record_x16_nor_id0', record_init)
        self.assertIn('"id1", s->record_x16_nor_id1', record_init)
        self.assertIn(
            "uint32_t parsed[5] = { 0, 0, 0, UINT16_MAX, UINT16_MAX };",
            machine,
        )
        self.assertIn('"unlock-addr0", 0x555', record_init)
        self.assertIn('"unlock-addr1", 0x2aa', record_init)
        self.assertIn("pow2ceil(s->record_x16_nor_size)", record_init)
        self.assertIn("record_x16_nor_alias", record_init)
        self.assertNotIn("sysbus_mmio_map_overlap", record_init)
        self.assertIn("find_record_amd_x16_nor", transport)
        self.assertIn("record-x16.raw", transport)
        self.assertIn("1 << (size - 1).bit_length()", transport)
        self.assertIn(
            "migrate_erased_raw_state(\n"
            "                                record_state, size, device_size",
            transport,
        )
        self.assertIn(
            "record_state, 0x200000, device_size,\n"
            "                                prepend=True",
            transport,
        )
        owner = Path(device_domain('storage.selection').__file__).read_text()
        self.assertIn("record_base + record_size != primary_profile[0]", owner)


    def test_secondary_nor_hides_power_of_two_backing_tail(self) -> None:
        machine = read_native_source(NATIVE / "msm5xxx-poc.c")
        transport = TRANSPORT_SOURCE.read_text()
        start = machine.index("    if (s->fujitsu_x16_nor_enabled) {")
        end = machine.index("    if (upper_nor_enabled) {", start)
        secondary_init = machine[start:end]

        self.assertIn("pow2ceil(s->secondary_nor_size)", secondary_init)
        self.assertIn("secondary_nor_alias", secondary_init)
        self.assertIn("device_size / 0x10000", secondary_init)
        self.assertIn("device_size != s->secondary_nor_size", secondary_init)
        self.assertIn(
            "s->secondary_nor_boot_layout ==", secondary_init)
        self.assertNotIn("s->secondary_nor_id0 ==", secondary_init)
        self.assertNotIn("s->secondary_nor_id1 ==", secondary_init)
        self.assertIn("if (bottom_boot || dual_boot) {", secondary_init)
        self.assertIn(
            "            if (dual_boot) {", secondary_init,
        )
        self.assertIn('"num-blocks2", 8', secondary_init)
        self.assertIn('"sector-length2", 0x2000', secondary_init)
        setter_start = machine.index(
            "static void msm5xxx_poc_set_fujitsu_x16_nor"
        )
        setter_end = machine.index(
            "static void msm5xxx_poc_set_primary_x16_nor", setter_start
        )
        setter = machine[setter_start:setter_end]
        self.assertNotIn("s->ram_base", setter)
        self.assertIn("s->secondary_primary_size = primary", setter)
        self.assertIn('!strcmp(layout, "bottom")', setter)
        self.assertIn('!strcmp(layout, "dual")', setter)
        self.assertIn("if (!s->memory_profile_enabled)", setter)
        self.assertIn("size == 0x200000", setter)
        self.assertIn("size == 0x800000", setter)
        self.assertIn("(uint64_t)base + size == primary", setter)
        self.assertIn(
            "s->secondary_primary_size != s->primary_nor_size", machine
        )
        self.assertIn(
            "s->secondary_nor_base >= s->ram_base || end > s->ram_base",
            machine,
        )
        self.assertIn("find_catalog_amd_x16_nor", transport)
        self.assertIn('"catalog-x16.raw"', transport)
        owner = Path(device_domain('storage.native_projection').__file__).read_text()
        self.assertIn("f\"{secondary_base:x}:{secondary_size:x}:\"", owner)
        self.assertIn(
            "bytes(self.decoder.flash.data), self.config.flash_size",
            Path(device_domain('storage.selection').__file__).read_text(),
        )


    def test_raw_nand_state_is_observable_without_ready_synthesis(self) -> None:
        machine = read_native_source(NATIVE / "msm5xxx-poc.c")
        start = machine.index("    case 0xac:")
        end = machine.index("    default:", start)
        telemetry = machine[start:end]

        for field in (
            "raw_nand_reads", "raw_nand_writes", "raw_nand_rejections",
            "raw_nand_mode", "raw_nand_status", "raw_nand_address_count",
            "raw_nand_cursor_valid", "raw_nand_spare_selected",
        ):
            self.assertIn(f"s->{field}", telemetry)
        self.assertNotIn("board_status_input", telemetry)
        self.assertNotIn("msm5xxx_poc_raw_nand_set_ready", machine)


















class RAMBootstrapTransportTests(unittest.TestCase):
    def test_detection_preserves_overrides_and_loaded_nor_is_revalidated(self):
        import argparse
        from msm5xxx_emulator.qemu import transport as qemu_transport
        from msm5xxx_emulator.detection import detect
        from test_bootstrap_sdram import synthetic_image

        with tempfile.TemporaryDirectory() as directory:
            firmware = Path(directory) / 'anonymous.bin'
            image = bytearray(synthetic_image())
            reset = 8 + (struct.unpack_from('<I', image)[0] & 0xffffff) * 4
            for pc in range(4, 0x20, 4):
                struct.pack_into('<I', image, pc,
                                 0xea000000 | (((reset - pc - 8) // 4) & 0xffffff))
            image = bytes(image)
            firmware.write_bytes(image)
            config = detect(firmware)
            self.assertEqual((config.ram_base, config.ram_size), (0x1000000, 0xffc000))
            self.assertIsNotNone(config.ram_bootstrap_profile)
            self.assertIsNone(config.ready_poll)
            for overrides in (argparse.Namespace(ram_size=0x800000),
                              argparse.Namespace(ram_base=0x1800000),
                              argparse.Namespace(load_address=0x10000000)):
                changed = detect(firmware, overrides)
                self.assertIsNone(changed.ram_bootstrap_profile)
            firmware.write_bytes(b'\0' * 4 + image[4:])
            self.assertIsNone(detect(firmware).ram_bootstrap_profile)
            firmware.write_bytes(image)

            def changed_seed(seed, *_args):
                return b'\0' * 4 + seed[4:], True

            listeners = []
            make_listener = qemu_transport.loopback_listener
            def listener():
                channel = make_listener()
                listeners.append(channel)
                return channel

            with mock.patch.object(qemu_transport, 'load_legacy_nor_state', changed_seed), \
                 mock.patch.object(qemu_transport, 'loopback_listener', listener), \
                 mock.patch.object(qemu_transport.subprocess, 'Popen',
                                   side_effect=AssertionError('unexpected QEMU launch')) as launch:
                with self.assertRaisesRegex(ValueError, 'reset-linked RAM profile'):
                    MODULE.Transport(Path('/unused'), firmware, Path(directory) / 'state',
                                     config=config)
                launch.assert_not_called()
            self.assertGreaterEqual(len(listeners), 3)
            self.assertTrue(all(channel.fileno() == -1 for channel in listeners))


