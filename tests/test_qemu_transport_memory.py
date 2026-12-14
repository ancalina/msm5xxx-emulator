from test_qemu_input_transport import *
from test_qemu_input_transport import _thumb_bl_bytes, _complete_byte_gpio_fixture, _assert_byte_gpio_owners_return


class QEMUInputTransportTests(InputProfile, unittest.TestCase):
    def test_distributed_matrix_memory_rows_and_numeric_packets(self):
        image = bytearray(0x100)
        struct.pack_into('<HH', image, 0x10, 0x480B, 0x7901)
        struct.pack_into('<HH', image, 0x20, 0x4807, 0x7900)
        struct.pack_into('<I', image, 0x40, 0x3000690)
        config = SimpleNamespace(load_address=0, flash_size=len(image),
                                 ram_base=0x1000000, ram_size=0x800000,
                                 board_status_input=None)
        profile = dict(grammar='distributed-six-byte-numeric-v1', rows=6,
                       columns=4, register_width=1, no_key=15,
                       single_key_column_sense=[14, 13, 11, 7],
                       register=0x3000694, presence_site=0x12, sense_site=0x22,
                       scanner_state=0x1000100, batch_state=0x1000200,
                       producer=dict(family='distributed-filtered-byte-ring32-v1',
                                     slots=32, wrap_mask=31,
                                     state=0x1000300, ring=0x1000400),
                       gpio_ports=[dict(address=address, mask=mask, shadow=0x1000500+i)
                                   for i, (address, mask) in enumerate(
                                       ((0x300066c, 0x62), (0x3000668, 6), (0x3000664, 0x80)))],
                       row_values=[[0x60,6,0x80], [0x42,6,0x80], [0x22,6,0x80],
                                   [0x62,4,0x80], [0x62,2,0x80], [0x62,6,0]],
                       global_values=[0,0,0],
                       token_cells=[dict(event=event, row=i % 6, column=i // 6)
                                    for i, event in enumerate(b'123456789*0#')])
        helper = MODULE.qemu_distributed_matrix_property
        self.assertEqual(helper(bytes(image), config, profile),
                         ('matrix-gpio=3000694:12:22:300066c:62:3000668:6:3000664:80', None))
        for changed, reason in (
            ({'grammar': 'unknown'}, 'unsupported-distributed-contract'),
            ({'register': 0x3000695}, 'invalid-gpio-ports'),
            ({'gpio_ports': []}, 'invalid-gpio-ports'),
            ({'row_values': list(reversed(profile['row_values']))}, 'invalid-gpio-row-order'),
            ({'global_values': [1,0,0]}, 'invalid-gpio-row-order'),
            ({'scanner_state': 0x1800000-9}, 'state-outside-ram'),
            ({'batch_state': None}, 'state-outside-ram'),
            ({'producer': None}, 'unclosed-ring-profile'),
            ({'sense_site': True}, 'sense-outside-primary-nor'),
            ({'sense_site': 0x12}, 'sense-outside-primary-nor'),
        ):
            self.assertEqual(helper(bytes(image), config, dict(profile, **changed)), (None, reason))
        config.board_status_input = SimpleNamespace(address=0x3000668)
        self.assertEqual(helper(bytes(image), config, profile), (None, 'conflicting-status-profile'))
        config.board_status_input.address = 0x3000670
        self.assertIsNotNone(helper(bytes(image), config, profile)[0])
        image[0x22] ^= 1
        self.assertEqual(helper(bytes(image), config, profile), (None, 'sense-load-shape-mismatch'))

        transport = object.__new__(MODULE.Transport)
        transport.matrix_input_profile = profile
        transport.matrix_held, transport.sideband_held = {}, set()
        transport.decoder = SimpleNamespace(input_error='')
        packets = []
        transport.input_socket = SimpleNamespace(sendall=packets.append)
        for i, bit in enumerate(range(11, 23)):
            self.assertTrue(transport.can_set_key(bit))
            self.assertTrue(transport.set_key(bit, True))
            self.assertFalse(transport.set_key(11 if bit != 11 else 12, True))
            self.assertTrue(transport.set_key(bit, False))
            self.assertEqual(packets[-2:], [bytes((0x80, 1, i % 6, [14,13][i // 6])),
                                           bytes((0x80, 0, 0, 0))])
        for bit in range(11):
            self.assertFalse(transport.can_set_key(bit))
        profile['token_cells'].append(dict(event=0x53, row=1, column=1))
        self.assertEqual(transport.can_set_key(5, 0x53), user_event_cell(transport, 0x53))  # No inferred OK alias.
        profile['token_cells'].append(dict(profile['token_cells'][0]))
        self.assertFalse(transport.can_set_key(11))
        with self.assertRaisesRegex(ValueError, 'distributed matrix setting'):
            MODULE.Transport(None, None, experimental_distributed=1)


    def test_memory_profile_fails_closed_outside_native_shape(self) -> None:
        config = SimpleNamespace(flash_size=0x01800000,
                                 ram_base=0x01800000,
                                 ram_size=0x00800000)
        registers = {name: 0 for name in MODULE.REGISTER_NAMES}
        registers.update(sp=0x01FFFFFC, cpsr=0xD3)
        self.assertEqual(
            MODULE.qemu_memory_profile(config, registers),
            "1800000:1800000:1fffffc",
        )
        for name, value in (("r0", 1), ("cpsr", 0x400001D3),
                            ("sp", 0x017FFFFC)):
            changed = {**registers, name: value}
            with self.subTest(name=name), self.assertRaises(ValueError):
                MODULE.qemu_memory_profile(config, changed)
        config.flash_size = config.ram_base + 1
        with self.assertRaises(ValueError):
            MODULE.qemu_memory_profile(config, registers)
        config.flash_size = 1
        with self.assertRaises(ValueError):
            MODULE.qemu_memory_profile(config, registers)


    def test_qemu_input_framing_survives_reset_and_reentry(self) -> None:
        source = read_native_source(NATIVE / "msm5xxx-poc.c")
        read_start = source.index("static void msm5xxx_poc_host_input_read")
        read_end = source.index("\nstatic ", read_start + 1)
        read_body = source[read_start:read_end]
        self.assertLess(
            read_body.index("s->matrix_input_buffer_length = 0;"),
            read_body.index("msm5xxx_poc_input_stream_write(s);"),
        )

        reset_start = source.index("static void msm5xxx_poc_reset")
        reset_end = source.index("\nstatic ", reset_start + 1)
        reset_body = source[reset_start:reset_end]
        self.assertNotIn("matrix_input_buffer_length = 0", reset_body)
        self.assertNotIn("matrix_input_ack_length = 0", reset_body)
        self.assertNotIn("g_source_remove(s->matrix_input_ack_watch)",
                         reset_body)
        self.assertIn("G_IO_HUP | G_IO_ERR | G_IO_NVAL", source)
        self.assertIn("CPUClass *cc = CPU_GET_CLASS(s->cpu);", reset_body)
        self.assertIn("s->reset_callbacks++;", reset_body)
        self.assertIn(
            "s->last_reset_callback_pc = cc->get_pc(CPU(s->cpu));",
            reset_body,
        )
        self.assertLess(
            reset_body.index("s->reset_callbacks++;"),
            reset_body.index("cpu_reset(CPU(s->cpu));"),
        )
        self.assertNotIn("s->reset_callbacks = 0", reset_body)
        self.assertNotIn("s->last_reset_callback_pc = 0", reset_body)

        mmio_start = source.index("\nstatic uint64_t msm5xxx_poc_read(")
        mmio_end = source.index("\nstatic ", mmio_start + 1)
        mmio_read = source[mmio_start:mmio_end]
        self.assertIn("case 0xbc:\n        return s->reset_callbacks;",
                      mmio_read)
        self.assertIn(
            "case 0xc0:\n        return s->last_reset_callback_pc;",
            mmio_read,
        )


    def test_ram_argument_preserves_non_mib_byte_counts(self) -> None:
        for size, expected in ((0x800000, "8M"), (0x1000000, "16M"),
                               (0xFFC000, "16760832B"), (0x80000, "524288B"),
                               (0x1001, "4097B")):
            with self.subTest(size=size):
                self.assertEqual(MODULE.qemu_ram_argument(size), expected)
        for size in (0, -1, True, 1.5, None):
            with self.subTest(invalid=size), self.assertRaises(ValueError):
                MODULE.qemu_ram_argument(size)


    def test_raw_loader_splits_at_machine_ram_limit(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            image = root / "firmware.bin"
            image.write_bytes(bytes(range(10)))

            arguments = MODULE.raw_loader_arguments(image, 4, root)

            self.assertEqual(arguments[::2], ["-device"] * 3)
            self.assertEqual(
                [argument.rsplit("addr=", 1)[1].split(",", 1)[0]
                 for argument in arguments[1::2]],
                ["0x0", "0x4", "0x8"],
            )
            self.assertEqual(
                b"".join((root / f"primary-{offset:08x}.raw").read_bytes()
                         for offset in (0, 4, 8)),
                bytes(range(10)),
            )
            limited = MODULE.raw_loader_arguments(image, 4, root, 6)
            self.assertEqual(
                b"".join((root / f"primary-{offset:08x}.raw").read_bytes()
                         for offset in (0, 4)),
                bytes(range(6)),
            )
            self.assertEqual(len(limited), 4)
            excluded = MODULE.raw_loader_arguments(
                image, 4, root, exclude=(4, 6)
            )
            self.assertEqual(
                [argument.rsplit("addr=", 1)[1].split(",", 1)[0]
                 for argument in excluded[1::2]],
                ["0x0", "0x6"],
            )
            self.assertEqual(
                b"".join((root / f"primary-{offset:08x}.raw").read_bytes()
                         for offset in (0, 6)),
                bytes(range(4)) + bytes(range(6, 10)),
            )


class RAMBootstrapTransportTests(unittest.TestCase):
    def test_reserved_ram_requires_same_image_layout_and_safe_stack(self):
        from copy import deepcopy
        from msm5xxx_emulator.core.config import LinkerLayout
        from test_bootstrap_sdram import synthetic_image

        image = synthetic_image()
        profile = MODULE.reset_copy_ram_profile(image)
        config = SimpleNamespace(
            load_address=0, flash_size=len(image), ram_base=profile['ram_base'],
            ram_size=profile['ram_size'], ram_bootstrap_profile=profile,
            linker=LinkerLayout(**profile['bootstrap_linker']),
        )
        self.assertEqual(MODULE.qemu_ram_reserved_property(image, config, 0x17ffffc),
                         'ram-reserved=1c00000:200000')
        for sp in (0x1bffffc, 0x1e00004, 0x1ffbffc):
            self.assertEqual(MODULE.qemu_ram_reserved_property(image, config, sp),
                             'ram-reserved=1c00000:200000')
        for sp in (True, 0x1000000, 0x1c00000, 0x1dffffc, 0x1e00000,
                   0x17ffffd, 0x2000000):
            with self.subTest(sp=sp), self.assertRaises(ValueError):
                MODULE.qemu_ram_reserved_property(image, config, sp)
        for key, value in (('reserved_base', 0x1a00000), ('reserved_size', 0x1000),
                           ('experimental', False), ('experimental', 1),
                           ('ram_size', float(profile['ram_size']))):
            changed = SimpleNamespace(**vars(config))
            changed.ram_bootstrap_profile = {**profile, key: value}
            with self.subTest(profile_key=key, value=value), self.assertRaises(ValueError):
                MODULE.qemu_ram_reserved_property(image, changed, 0x17ffffc)
        for key, value in (('ram_base', 0x1800000), ('ram_size', 0x800000),
                           ('flash_size', 4), ('load_address', False)):
            changed = SimpleNamespace(**{**vars(config), key: value})
            with self.subTest(config_key=key), self.assertRaises(ValueError):
                MODULE.qemu_ram_reserved_property(image, changed, 0x17ffffc)
        changed = SimpleNamespace(**vars(config))
        changed.linker = LinkerLayout(**{**profile['bootstrap_linker'], 'data_source': 0})
        with self.assertRaises(ValueError):
            MODULE.qemu_ram_reserved_property(image, changed, 0x17ffffc)
        with self.assertRaises(ValueError):
            MODULE.qemu_ram_reserved_property(b'\0' * 4 + image[4:], config, 0x17ffffc)
        self.assertIsNone(MODULE.qemu_ram_reserved_property(
            b'', SimpleNamespace(ram_bootstrap_profile=None), 0))


