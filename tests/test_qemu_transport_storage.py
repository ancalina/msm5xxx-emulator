from test_qemu_input_transport import *
from test_qemu_input_transport import _thumb_bl_bytes, _complete_byte_gpio_fixture, _assert_byte_gpio_owners_return


class QEMUInputTransportTests(InputProfile, unittest.TestCase):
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
        image = b"fsd_amd.c\0...\x0b$USER_DIRS\0"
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
            "if (s->primary_x16_write_while_suspended && !intel_c3) {", primary_init,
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
            "dual_boot = s->secondary_nor_size == 0x800000 &&", secondary_init)
        self.assertIn(
            "s->secondary_nor_base < s->secondary_primary_size", secondary_init)
        for identifier in ("0x227e", "0x009c"):
            self.assertIn(f"s->secondary_nor_id1 == {identifier}", secondary_init)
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


    def test_eeprom_gpio_profile_accepts_split_bank_open_drain_shape(
            self) -> None:
        image = bytearray(b"\xff" * 0x1400)
        write, read = 0x800, 0xEB0
        writer, ack, reader = write - 0x12C, write - 0x1D2, read - 0x718
        image[write:write + len(EEPROM.EEPROM_24LCXX_X430_WRITE_PREFIX)] = (
            EEPROM.EEPROM_24LCXX_X430_WRITE_PREFIX
        )
        image[read:read + len(EEPROM.EEPROM_24LCXX_X430_READ_PREFIX)] = (
            EEPROM.EEPROM_24LCXX_X430_READ_PREFIX
        )
        _complete_byte_gpio_fixture(image, writer, reader, ack)
        _assert_byte_gpio_owners_return(self, bytes(image), (writer, reader, ack))
        config = SimpleNamespace(
            eeprom_read_address=read, eeprom_write_address=write,
            eeprom_geometry_address=0x01001000, load_address=0,
        )

        self.assertEqual(
            MODULE.eeprom_gpio_profile(bytes(image), config),
            ((0x03000660, 4, 1, 0, 0x20, 0x18, 0x8000), None),
        )
        # Change the SDA direction mask in executed code: the sample is no
        # longer released from output mode, so the native GPIO tuple rejects.
        MODULE.struct.pack_into("<H", image, ack + 0x24, 0x2102)
        self.assertEqual(
            MODULE.eeprom_gpio_profile(bytes(image), config),
            (None, "gpio-line-shape-mismatch"),
        )


    def test_eeprom_gpio_profile_accepts_inline_reader_sample(self) -> None:
        image = bytearray(b"\xff" * 0x1400)
        write, read = 0x800, 0xEB0
        writer, ack, reader = write - 0x12C, write - 0x1D2, read - 0x718
        image[write:write + len(EEPROM.EEPROM_24LCXX_X430_WRITE_PREFIX)] = (
            EEPROM.EEPROM_24LCXX_X430_WRITE_PREFIX
        )
        image[read:read + len(EEPROM.EEPROM_24LCXX_X430_READ_PREFIX)] = (
            EEPROM.EEPROM_24LCXX_X430_READ_PREFIX
        )
        _complete_byte_gpio_fixture(image, writer, reader, ack, reader_calls_ack=False)
        config = SimpleNamespace(
            eeprom_read_address=read, eeprom_write_address=write,
            eeprom_geometry_address=0x01001000, load_address=0,
        )
        self.assertEqual(
            MODULE.eeprom_gpio_profile(bytes(image), config),
            ((0x03000660, 4, 1, 0, 0x20, 0x18, 0x8000), None),
        )
        MODULE.struct.pack_into("<H", image, ack + 0x24, 0x2102)
        self.assertEqual(
            MODULE.eeprom_gpio_profile(bytes(image), config),
            (None, "gpio-line-shape-mismatch"),
        )


    def test_eeprom_gpio_profile_accepts_x270_protocol_class(self) -> None:
        image = bytearray(b"\xff" * 0x3000)
        write, read, initializer = 0x1000, 0x16D0, 0x2400
        writer, reader = write - 0x2DC, read - 0x7F8
        geometry = 0x0119BA08
        image[write:write + len(EEPROM.EEPROM_24LCXX_X270_WRITE_PREFIX)] = (
            EEPROM.EEPROM_24LCXX_X270_WRITE_PREFIX
        )
        image[read:read + len(EEPROM.EEPROM_24LCXX_X270_READ_PREFIX)] = (
            EEPROM.EEPROM_24LCXX_X270_READ_PREFIX
        )
        image[initializer:initializer + 18] = bytes.fromhex(
            "01200449c0030880012088700020c8707047"
        )
        for position in (write + 0x3EC, read + 0x3EC,
                         initializer + 0x14):
            MODULE.struct.pack_into("<I", image, position, geometry)
        image[0x2E00:0x2E0B] = b"nv24lcxx.c\0"

        shapes = (
            (writer, "f0b5071c"),
            (writer + 0x18, "2b7808263343"),
            (writer + 0x28, "2b702b782372"),
            (writer + 0x2E, "13780b43137013782373"),
            (writer + 0x3E, "137013782373"),
            (reader, "f0b50027"),
            (reader + 0x0E, "0a782a430a700b78"),
            (reader + 0x1A, "1373"),
            (reader + 0x1C, "2678330900d38027"),
            (reader + 0x24, "0b785b085b000b700b781373"),
            (write + 0xBE, "08251178294311701178"),
            (write + 0xCA, "1173"),
            (read + 0x304, "082311789943117011"),
            (read + 0x310, "1173"),
            (read + 0x324, "2070"),
        )
        for position, value in shapes:
            raw = bytes.fromhex(value)
            image[position:position + len(raw)] = raw
        MODULE.struct.pack_into("<H", image, writer + 0x12, 0x4C66)
        MODULE.struct.pack_into("<I", image, writer + 0x1AC, 0x03000660)
        MODULE.struct.pack_into("<H", image, reader + 0x04, 0x4C46)
        MODULE.struct.pack_into("<H", image, reader + 0x16, 0x4A42)
        MODULE.struct.pack_into("<I", image, reader + 0x120, 0x03000668)
        MODULE.struct.pack_into("<H", image, write + 0xC8, 0x4A01)
        MODULE.struct.pack_into("<I", image, write + 0xD0, 0x03000670)
        MODULE.struct.pack_into("<H", image, read + 0x30E, 0x4A02)
        MODULE.struct.pack_into("<I", image, read + 0x318, 0x03000670)
        displacement = reader - (read + 0x320 + 4)
        MODULE.struct.pack_into(
            "<2H", image, read + 0x320,
            0xF000 | (displacement >> 12 & 0x7FF),
            0xF800 | (displacement >> 1 & 0x7FF),
        )
        config = SimpleNamespace(
            eeprom_read_address=read, eeprom_write_address=write,
            eeprom_geometry_address=geometry, load_address=0,
        )

        self.assertEqual(
            MODULE.eeprom_gpio_profile(bytes(image), config),
            ((0x03000660, 8, 8, 0xC, 1, 0x1C, 0x8000), None),
        )
        image[reader + 0x1E] ^= 1
        self.assertEqual(
            MODULE.eeprom_gpio_profile(bytes(image), config),
            (None, "gpio-line-shape-mismatch"),
        )


    def test_eeprom_gpio_profile_accepts_f7f6_shadow_gpio_class(self) -> None:
        image = bytearray(b"\xff" * 0x3000)
        write, read, initializer = 0x1000, 0x16D8, 0x2400
        writer, ack, reader = write - 0x16C, write - 0x216, read - 0x754
        geometry = 0x01208494
        image[write:write + len(EEPROM.EEPROM_24LCXX_X7700_WRITE_PREFIX)] = (
            EEPROM.EEPROM_24LCXX_X7700_WRITE_PREFIX
        )
        image[read:read + len(EEPROM.EEPROM_24LCXX_X430_READ_PREFIX)] = (
            EEPROM.EEPROM_24LCXX_X430_READ_PREFIX
        )
        image[initializer:initializer + len(EEPROM.EEPROM_24LCXX_X7700_INIT_SIGNATURE)] = (
            EEPROM.EEPROM_24LCXX_X7700_INIT_SIGNATURE
        )
        for position in (write + 0x3EC, read + 0x3E8, initializer + 0x14):
            MODULE.struct.pack_into("<I", image, position, geometry)
        image[0x2E00:0x2E0B] = b"nv24lcxx.c\0"
        shapes = (
            (writer, "f0b5071c80260724"),
            (writer + 0x1A, "0123117819431170"),
            (writer + 0x26, "11710028"),
            (writer + 0x3C, "2023117819431170"),
            (writer + 0x60, "99431170"),
            (ack + 0x0A, "4908490011701178"),
            (ack + 0x14, "11720028"),
            (ack + 0x2E, "2978103c2170"),
            (reader, "f0b50027"),
            (reader + 0x12, "194a202311781943"),
            (reader + 0x38, "400801d301200743"),
        )
        for position, value in shapes:
            raw = bytes.fromhex(value)
            image[position:position + len(raw)] = raw

        def put_literal(pc: int, register: int, value: int, pool: int) -> None:
            bias = (pc + 4) & ~3
            imm = (pool - bias) // 4
            MODULE.struct.pack_into("<H", image, pc, 0x4800 | register << 8 | imm)
            MODULE.struct.pack_into("<I", image, pool, value)

        put_literal(writer + 0x24, 2, 0x03000660, 0x1100)
        put_literal(writer + 0x46, 2, 0x03000660, 0x1104)
        put_literal(ack + 0x12, 2, 0x03000670, 0x1108)
        put_literal(ack + 0x28, 4, 0x03000670, 0x110C)
        put_literal(reader + 0x04, 6, 0x03000664, 0x1110)
        put_literal(reader + 0x1E, 2, 0x03000664, 0x1114)
        config = SimpleNamespace(
            eeprom_read_address=read, eeprom_write_address=write,
            eeprom_geometry_address=geometry, load_address=0,
        )
        self.assertEqual(
            MODULE.eeprom_gpio_profile(bytes(image), config),
            ((0x03000660, 4, 1, 0, 0x20, 0x18, 0x8000), None),
        )
        image[writer + 0x1A] ^= 1
        self.assertEqual(
            MODULE.eeprom_gpio_profile(bytes(image), config),
            (None, "gpio-line-shape-mismatch"),
        )


    def test_eeprom_gpio_profile_accepts_lock_wrapped_shadow_gpio(self) -> None:
        path = firmware_path("incoming-20261117", "SPH-X2509.bin")
        image = path.read_bytes()
        config = SimpleNamespace(
            eeprom_read_address=494788, eeprom_write_address=493036,
            eeprom_geometry_address=18355568, load_address=0,
        )
        self.assertEqual(
            MODULE.eeprom_gpio_profile(image, config),
            ((0x03000660, 4, 1, 0, 0x20, 0x18, 0x8000), None),
        )
        changed = bytearray(image)
        changed[(493036 - 0x168) + 0x3C] ^= 1
        self.assertEqual(
            MODULE.eeprom_gpio_profile(bytes(changed), config),
            (None, "gpio-line-shape-mismatch"),
        )


    def test_eeprom_gpio_profile_accepts_f6f7_protocol_class(self) -> None:
        image = bytearray(b"\xff" * 0x4000)
        write, read, initializer = 0x1000, 0x16D0, 0x2400
        geometry = 0x0119BA08
        image[write:write + len(EEPROM.EEPROM_24LCXX_F6F7_WRITE_PREFIX)] = (
            EEPROM.EEPROM_24LCXX_F6F7_WRITE_PREFIX
        )
        image[read:read + len(EEPROM.EEPROM_24LCXX_X270_READ_PREFIX)] = (
            EEPROM.EEPROM_24LCXX_X270_READ_PREFIX
        )
        image[initializer:initializer + 18] = bytes.fromhex(
            "01200449c0030880012088700020c8707047"
        )
        for position in (write + 0x3E8, read + 0x3EC,
                         initializer + 0x14):
            MODULE.struct.pack_into("<I", image, position, geometry)
        image[0x3A00:0x3A0B] = b"nv24lcxx.c\0"

        low_write, low_read = 0x2C00, 0x2D00
        image[low_write:low_write + 8] = bytes.fromhex(
            "f0b5071c1e481f49"
        )
        MODULE.struct.pack_into("<2I", image, low_write + 0x80,
                                0x03000660, 0x03000668)
        image[low_read:low_read + 6] = bytes.fromhex("f0b500271e48")
        MODULE.struct.pack_into("<I", image, low_read + 0x80, 0x03000668)

        def call(position: int, target: int) -> None:
            displacement = target - (position + 4)
            MODULE.struct.pack_into(
                "<2H", image, position,
                0xF000 | (displacement >> 12 & 0x7FF),
                0xF800 | (displacement >> 1 & 0x7FF),
            )

        for index in range(16):
            call(0x1400 + index * 4, low_write)
        for index in range(2):
            call(0x1480 + index * 4, low_read)
        config = SimpleNamespace(
            eeprom_read_address=read, eeprom_write_address=write,
            eeprom_geometry_address=geometry, load_address=0,
        )

        self.assertEqual(
            MODULE.eeprom_gpio_profile(bytes(image), config),
            ((0x03000660, 8, 8, 0xC, 1, 0x1C, 0x8000), None),
        )
        MODULE.struct.pack_into("<I", image, low_write + 0x80, 0x03000728)
        self.assertEqual(
            MODULE.eeprom_gpio_profile(bytes(image), config),
            (None, "transport-entry-signature-mismatch"),
        )


    def test_eeprom_gpio_profile_rejects_incomplete_x7700_source(self) -> None:
        image = bytearray(b"\xff" * 0x5000)
        write, read, initializer = 0x1000, 0x16B0, 0x3000
        writer, reader = write - 0x160, read - 0x728
        geometry, descriptor = 0x01002000, 0x01000100
        image[write:write + len(EEPROM.EEPROM_24LCXX_X7700_WRITE_PREFIX)] = (
            EEPROM.EEPROM_24LCXX_X7700_WRITE_PREFIX
        )
        image[read:read + len(EEPROM.EEPROM_24LCXX_X7700_READ_PREFIX)] = (
            EEPROM.EEPROM_24LCXX_X7700_READ_PREFIX
        )
        image[initializer:initializer + 18] = bytes.fromhex(
            "01200449c0030880012088700020c8707047"
        )
        for position in (write + 0x3EC, read + 0x3E8,
                         initializer + 0x14):
            MODULE.struct.pack_into("<I", image, position, geometry)
        image[0x3F00:0x3F0B] = b"nv24lcxx.c\0"
        shapes = (
            (writer, "f0b5071c80260724"),
            (writer + 0x18, "324a202391891943918191891268"),
            (writer + 0x3A, "2a4a402391891943918191891268"),
            (writer + 0x5A, "224a402391899943918191891268"),
            (writer + 0x74, "1b4a202391899943918191891268"),
            (writer + 0x96, "134a402391891943918191891268"),
            (writer + 0xB6, "0b4a402391899943918191891268"),
            (reader, "f0b500271a4e0024"),
            (reader + 0x12, "184a402391891943918191891268"),
            (reader + 0x32, "30783f0e800901d301200743"),
            (reader + 0x42, "0c4a402391899943918191891268"),
        )
        for position, value in shapes:
            raw = bytes.fromhex(value)
            image[position:position + len(raw)] = raw
        MODULE.struct.pack_into("<I", image, writer + 0xE4, descriptor)
        MODULE.struct.pack_into("<II", image, reader + 0x70,
                                0x03000720, descriptor)
        MODULE.struct.pack_into("<III", image, 0x3900,
                                0x03000720, 0x03000720, 0x0300072C)
        config = SimpleNamespace(
            eeprom_read_address=read, eeprom_write_address=write,
            eeprom_geometry_address=geometry, load_address=0,
            linker=SimpleNamespace(
                data_source=0x3800, data_target=0x01000000,
                data_size=0x1000,
            ),
        )

        # The excerpt supplies entry and descriptor fragments but omits
        # complete function control flow. It cannot authorize the GPIO owner.
        self.assertEqual(
            MODULE.eeprom_gpio_profile(bytes(image), config),
            (None, "gpio-line-shape-mismatch"),
        )
        image[reader + 0x34] ^= 1
        self.assertEqual(
            MODULE.eeprom_gpio_profile(bytes(image), config),
            (None, "gpio-line-shape-mismatch"),
        )


    def test_eeprom_gpio_profile_accepts_f7f6_protocol_class(self) -> None:
        image = bytearray(b"\xff" * 0x1800)
        write, read, initializer = 0x400, 0xAD8, 0x1200
        writer, ack, reader = write - 0x16C, write - 0x216, read - 0x754
        geometry = 0x01208494
        image[write:write + len(EEPROM.EEPROM_24LCXX_X7700_WRITE_PREFIX)] = (
            EEPROM.EEPROM_24LCXX_X7700_WRITE_PREFIX
        )
        image[read:read + len(EEPROM.EEPROM_24LCXX_X430_READ_PREFIX)] = (
            EEPROM.EEPROM_24LCXX_X430_READ_PREFIX
        )
        image[initializer:initializer + 18] = bytes.fromhex(
            "01200449c0030880012088700020c8707047"
        )
        for position in (write + 0x3EC, read + 0x3E8,
                         initializer + 0x14):
            MODULE.struct.pack_into("<I", image, position, geometry)
        image[0x1700:0x170B] = b"nv24lcxx.c\0"
        _complete_byte_gpio_fixture(image, writer, reader, ack)
        _assert_byte_gpio_owners_return(self, bytes(image), (writer, reader, ack))
        config = SimpleNamespace(
            eeprom_read_address=read, eeprom_write_address=write,
            eeprom_geometry_address=geometry, load_address=0,
        )

        self.assertEqual(
            MODULE.eeprom_gpio_profile(bytes(image), config),
            ((0x03000660, 4, 1, 0, 0x20, 0x18, 0x8000), None),
        )
        MODULE.struct.pack_into("<H", image, ack + 0x24, 0x2102)
        self.assertEqual(
            MODULE.eeprom_gpio_profile(bytes(image), config),
            (None, "gpio-line-shape-mismatch"),
        )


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


