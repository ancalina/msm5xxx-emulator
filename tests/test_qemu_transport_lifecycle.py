from test_qemu_input_transport import *
from test_qemu_input_transport import _thumb_bl_bytes, _complete_byte_gpio_fixture, _assert_byte_gpio_owners_return


class QEMUInputTransportTests(InputProfile, unittest.TestCase):
    def test_sv130_low5_property_from_real_qemu_decoder(self):
        from msm5xxx_emulator.detection.registry import device_domain
        detect = boot_plan.detect
        from msm5xxx_emulator.qemu.decoder import QemuDecoder

        source = firmware_path("LG-SV130.bin")
        with tempfile.TemporaryDirectory(prefix="sv130-qemu-decoder-") as directory:
            copied = Path(directory) / "renamed-input.bin"
            shutil.copyfile(source, copied)
            config = detect(copied)
            config.flash_state = str(Path(directory) / "state.flash")
            if config.secondary_flash_address:
                config.secondary_flash_state = str(
                    Path(directory) / "state.secondary"
                )
            if config.upper_flash_address is not None:
                config.upper_flash_state = str(Path(directory) / "state.upper")

            decoder = QemuDecoder(config)
            profile = decoder.direct_input_profile
            self.assertEqual(decoder.direct_input_detection, "accepted")
            self.assertEqual(profile["function"], 0x8216c)
            self.assertEqual(profile["prologue"], 0x8216e)
            self.assertEqual(profile["global_sense_sites"], [0x82192])
            self.assertEqual(profile["row_sense_sites"], [0x822b8, 0x822d4])
            self.assertEqual(decoder.direct_input_positions[11], (ord("1"), 1, 3))
            self.assertEqual(MODULE.qemu_low5_matrix_property(
                decoder.image, config, profile
            ), ("matrix-low5=18383f4:82194:822ba:822d6", None))
            self.assertEqual(MODULE.qemu_low5_rex_c80_property(
                config, profile
            ), ("rex-static-c80=3000c80:3000c94:200:4c4b40:1800000:3460:"
                "1a3c398:3800068:21c:183c548:e3a4:3", None))
            full_image = copied.read_bytes()
            rex_property = MODULE.qemu_low5_rex_c80_property(
                config, profile
            )[0]
            expected_seed = (0x01800000, 0x00800000, 0x01800000)
            self.assertEqual(MODULE.qemu_sv130_initial_ram_seed(
                full_image, config, profile, rex_property, enabled=True
            ), expected_seed)
            from copy import copy
            without_model = copy(config)
            without_model.model = None
            self.assertEqual(MODULE.qemu_sv130_initial_ram_seed(
                full_image, without_model, profile, rex_property, enabled=True
            ), expected_seed)
            altered_code = bytearray(full_image)
            altered_code[0x00da1530] ^= 1
            self.assertIsNone(MODULE.qemu_sv130_initial_ram_seed(
                altered_code, without_model, profile, rex_property, enabled=True
            ))
            self.assertIsNone(MODULE.qemu_sv130_initial_ram_seed(
                full_image, config, profile, rex_property, enabled=False
            ))
            self.assertIsNone(MODULE.qemu_sv130_initial_ram_seed(
                full_image, config, profile, "rex-static-c80=wrong", enabled=True
            ))
            from copy import copy, deepcopy
            bad_layout = copy(config)
            bad_layout.ram_image_offset += 4
            self.assertIsNone(MODULE.qemu_sv130_initial_ram_seed(
                full_image, bad_layout, profile, rex_property, enabled=True
            ))
            bad_source = bytearray(full_image)
            bad_source[0x01800000] = 0
            self.assertIsNone(MODULE.qemu_sv130_initial_ram_seed(
                bad_source, config, profile, rex_property, enabled=True
            ))
            wrong_scanner = dict(profile, row_sense_sites=[0x822b8])
            self.assertEqual(MODULE.qemu_low5_rex_c80_property(
                config, wrong_scanner
            ), (None, None))
            wrong_route = deepcopy(profile)
            wrong_route["timer_bridge"]["irq_route"]["status_bank_count"] = 2
            self.assertEqual(MODULE.qemu_low5_rex_c80_property(
                config, wrong_route
            ), (None, "scanner-c80-route-unclosed"))


    def test_sd840_contacts_require_timer_descriptor_and_isolation(self):
        image = bytearray(0x600)
        scanner, registration, descriptor = 0x100, 0x400, 0x181661c
        for site in (0x10, 0x20):
            struct.pack_into('<2H', image, site, 0x6b40, 0x8800)
        for offset in (0x5a, 0x80):
            struct.pack_into('<4H', image, scanner + offset,
                             0x6b40, 0x8800, 0x0940, 0xd200)
        struct.pack_into('<7H', image, scanner + 0x68,
                         0x231f, 0x8d91, 0x4319, 0x8591, 0x8d91, 0x6a12, 0x8011)
        struct.pack_into('<5H', image, registration - 0xc2,
                         0x6b78, 0x8800, 0x0940, 0xd207, 0x2051)
        profile = dict(grammar='lg-descriptor-low5-6x5-raw-v1', rows=6,
                       columns=5, sense_bits=5, no_key=31,
                       row_order=list(range(6)),
                       single_key_column_sense=[30,29,27,23,15],
                       register=0x300072c, descriptor_pointer=descriptor,
                       descriptor_mmio_provenance='closed',
                       event_sink_validation='validated-raw-enqueue-callsites',
                       event_sink_family='lg-descriptor-raw-keypad-v1',
                       function=scanner, event_codes=list(b'123456789*0#') + [0]*18,
                       timer_bridge={'scanner':scanner, 'initial':25, 'reload':25,
                                     'registration_callsite':registration},
                       global_sense_sites=[0x10], row_sense_sites=[0x20])
        config = SimpleNamespace(load_address=0, flash_size=len(image),
                                 ram_base=0x1800000, ram_size=0x800000,
                                 board_status_input=None)
        with mock.patch.object(
                FirmwareFacts, 'thumb_literal_value', autospec=True,
                side_effect=lambda _facts, _position, _register: descriptor):
            self.assertEqual(MODULE.qemu_low5_matrix_property(bytes(image), config, profile),
                ('matrix-low5=181661c:12:22:15c:182:340', None))
            numeric = MODULE.qemu_sd840_numeric_profile(profile)
            self.assertEqual({bit: v['event'] for bit, v in numeric['provisional_mappings'].items()},
                             dict(zip(range(11,23), b'123456789*0#')))
            from msm5xxx_emulator.devices.input import InputMixin
            positions = InputMixin._direct_matrix_positions(numeric)
            self.assertEqual(set(positions), set(range(11,23)))
            self.assertEqual(positions[11][0], ord('1'))
            self.assertEqual(positions[21][0], ord('0'))
            image[scanner + 0x68] = 0x0f  # Preserve row 4: SD9210-like precheck.
            self.assertIsNone(MODULE.qemu_sd840_low5_contacts(bytes(image), config, profile))
            image[scanner + 0x68] = 0x1f
            bad = dict(profile, timer_bridge=dict(profile['timer_bridge'], reload=20))
            self.assertIsNone(MODULE.qemu_sd840_low5_contacts(bytes(image), config, bad))
            struct.pack_into('<H', image, registration - 0x15a, 0x2700)
            self.assertIsNone(MODULE.qemu_sd840_low5_contacts(bytes(image), config, profile))


    def test_status_option_is_explicit_detector_gated_and_non_fold(self):
        matrix = dict(grammar="indirect-halfword-six-row-v1",
                      descriptor=0x1000000, queue_sink="0x500")
        candidate = dict(descriptor=0x1000000, queue_sink=0x500)
        helper = MODULE.qemu_halfword_status_property
        with mock.patch.object(INPUT_PROJECTION, 'resolve_indirect_board_status',
                        return_value=(candidate, 'static-candidate', [])) as resolver:
            self.assertEqual(helper(b'', 0, matrix, None), (None, None))
            resolver.assert_not_called()
            for level in (0, 4):
                self.assertEqual(helper(b'', 0, matrix, level), (
                    f'board-status-input=3000720:4:{level:x},board-status-descriptor=1000000', None))
            for level in (False, True, 1, -1, 4.0, '4'):
                self.assertEqual(helper(b'', 0, matrix, level), (None, 'invalid-level'))
            self.assertEqual(helper(b'', 0, None, 4), (None, 'halfword-matrix-not-admitted'))
            self.assertEqual(helper(b'', 0, matrix, 4, object()), (None, 'conflicting-status-profile'))
            self.assertEqual(helper(b'', 0, dict(matrix, descriptor=0x1000100), 4),
                             (None, 'matrix-status-mismatch'))
            resolver.return_value = (None, 'ambiguous-status-helpers', [])
            self.assertEqual(helper(b'', 0, matrix, 4), (None, 'ambiguous-status-helpers'))
        for options in (dict(experimental_status_level=4),
                        dict(experimental_halfword=True, experimental_status_level=True)):
            with self.assertRaisesRegex(ValueError, 'status level requires'):
                MODULE.Transport(Path('unused'), Path('unused'), **options)
        # Electrical experiment does not install a config profile or expose fold UI.
        transport = object.__new__(MODULE.Transport)
        transport.config = SimpleNamespace(board_status_input=None)
        transport.board_status_snapshot = None
        self.assertFalse(transport.can_set_fold())


    def test_loopback_transport_and_cancelled_picker(self) -> None:
        listener = MODULE.loopback_listener()
        try:
            self.assertEqual(listener.family, MODULE.socket.AF_INET)
            self.assertEqual(listener.getsockname()[0], "127.0.0.1")
        finally:
            listener.close()
        argv = ["live_display.py", "--qemu", "qemu-system-arm"]
        with mock.patch.object(sys, "argv", argv), \
             mock.patch.object(MODULE.tk, "Tk"), \
             mock.patch.object(MODULE, "FirmwareLibrary"), \
             mock.patch.object(MODULE, "choose_from_library",
                               return_value=None) as chooser, \
             mock.patch.object(MODULE, "Transport") as transport:
            self.assertEqual(MODULE.main(), 0)
        chooser.assert_called_once()
        transport.assert_not_called()


    def test_launcher_uses_persistent_state_by_default(self) -> None:
        argv = [
            "live_display.py", "phone.bin",
            "--qemu", "qemu-system-arm",
        ]
        state_root = Path("/tmp/msm5xxx-state-root")
        with mock.patch.object(sys, "argv", argv), \
             mock.patch.object(MODULE, "DEFAULT_STATE_ROOT", state_root), \
             mock.patch.object(MODULE.tk, "Tk") as make_root, \
             mock.patch.object(MODULE, "LiveWindow") as make_window:
            self.assertEqual(MODULE.main(), 0)
        make_window.assert_called_once_with(
            make_root.return_value,
            Path("phone.bin").resolve(),
            Path("qemu-system-arm").resolve(),
            (state_root / "qemu-state").resolve(),
            False,
        )
        make_window.return_value._close.assert_called_once_with()


    def test_transport_accept_reports_early_qemu_exit(self) -> None:
        transport = object.__new__(MODULE.Transport)
        transport.process = SimpleNamespace(poll=lambda: 2)
        transport.stderr = io.StringIO("bad QEMU option")
        listener = mock.Mock()
        listener.accept.side_effect = MODULE.socket.timeout

        with self.assertRaisesRegex(RuntimeError, "bad QEMU option"):
            transport._accept_qemu(listener)
        listener.settimeout.assert_called_once_with(0.1)


    def test_transport_timeout_retains_channel_and_process_diagnostics(self) -> None:
        transport = object.__new__(MODULE.Transport)
        transport.process = SimpleNamespace(poll=lambda: None)
        transport.stderr = io.StringIO('waiting for device initialization')
        listener = mock.Mock()
        listener.accept.side_effect = MODULE.socket.timeout
        with self.assertRaisesRegex(TimeoutError, r'\(LCD\).*still running'):
            transport._accept_qemu(listener, 'LCD')
        self.assertEqual(transport.stderr.tell(), 0)  # Child owns the live offset.
        self.assertEqual(listener.accept.call_count, 50)
        transport.process = mock.Mock()
        transport.process.poll.side_effect = [None] * 50 + [2]
        with self.assertRaisesRegex(RuntimeError, r'status 2.*\(LCD\)'):
            transport._accept_qemu(listener, 'LCD')


    def test_startup_failure_reaps_qemu_before_reading_stderr(self) -> None:
        for failure in (ConnectionResetError(10054, "connection reset"),
                        TimeoutError("waiting for LCD connection")):
            for status in (None, 1):
                with self.subTest(failure=failure, status=status):
                    transport = object.__new__(MODULE.Transport)
                    transport.process = SimpleNamespace(poll=lambda: status)
                    transport.stderr = io.StringIO()
                    def terminate():
                        transport.stderr.write("device initialization failed")
                    transport._terminate_process = mock.Mock(side_effect=terminate)
                    result = transport._startup_error(failure)
                    transport._terminate_process.assert_called_once_with()
                    self.assertIsInstance(result, RuntimeError)
                    self.assertIn(str(failure), str(result))
                    self.assertIn("QEMU stderr:\ndevice initialization failed", str(result))
                    self.assertEqual("QEMU exit status 1" in str(result), status == 1)


    def test_qemu_state_directory_is_firmware_scoped(self) -> None:
        first = SimpleNamespace(firmware_sha256="a" * 64)
        second = SimpleNamespace(firmware_sha256="b" * 64)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertEqual(MODULE.qemu_state_directory(root, first),
                             root / ("a" * 64))
            (root / "primary-writable.raw").write_bytes(b"legacy")
            self.assertEqual(MODULE.qemu_state_directory(root, first), root)
            self.assertEqual(MODULE.qemu_state_directory(root, first), root)
            self.assertEqual(MODULE.qemu_state_directory(root, second),
                             root / ("b" * 64))
            self.assertEqual(
                (root / MODULE.LEGACY_STATE_OWNER).read_text().strip(),
                "a" * 64,
            )
            self.assertIsNone(MODULE.qemu_state_directory(None, first))
            with self.assertRaises(ValueError):
                MODULE.qemu_state_directory(root, SimpleNamespace(
                    firmware_sha256="../shared"
                ))


    def test_qemu_state_directory_recovers_flat_mapped_primary_state(self) -> None:
        first = SimpleNamespace(firmware_sha256="a" * 64)
        second = SimpleNamespace(firmware_sha256="b" * 64)
        for name in (
                "mapped-primary-x16.raw",
                "mapped-primary-x16-upper.raw"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / name).write_bytes(b"legacy")

                self.assertEqual(MODULE.qemu_state_directory(root, first), root)
                self.assertEqual(MODULE.qemu_state_directory(root, second),
                                 root / ("b" * 64))


    def test_primary_x16_detectors_must_agree(self) -> None:
        legacy = (0x10000, 0x40000, 0x10000, 0x98, 0x84)
        uniform = (0x10000, 0x40000, ((4, 0x10000),), 0x98, 0x84)
        segmented = (
            0x10000, 0x40000,
            ((2, 0x10000), (16, 0x2000)), 0x98, 0x84,
        )
        self.assertEqual(
            MODULE.select_primary_x16_nor_profile(legacy, uniform),
            (legacy, uniform[2], None),
        )
        self.assertEqual(
            MODULE.select_primary_x16_nor_profile(legacy, segmented),
            (None, None, "detector-conflict"),
        )
        self.assertEqual(
            MODULE.select_primary_x16_nor_profile(None, segmented),
            ((0x10000, 0x40000, 0x10000, 0x98, 0x84), segmented[2], None),
        )


    def test_settings_restart_replaces_transport_with_saved_profile(self) -> None:
        events: list[str] = []
        firmware = Path("/tmp/settings.bin")
        config = SimpleNamespace(
            model="Detected", verified_model=None, chipset="MSM5000",
            width=128, height=160,
        )
        old_transport = mock.Mock()
        old_transport.interrupt.side_effect = lambda: events.append("interrupt")
        old_transport.close.side_effect = lambda: events.append("close")
        old_worker = mock.Mock()
        worker_running = [True]
        old_worker.is_alive.side_effect = lambda: worker_running[0]

        def join_worker() -> None:
            events.append("join")
            worker_running[0] = False

        old_worker.join.side_effect = join_worker
        new_transport = mock.Mock(
            config=config, decoder=mock.Mock(), replay=mock.Mock()
        )
        new_worker = mock.Mock()
        new_worker.start.side_effect = lambda: events.append("start")

        window = MODULE.LiveWindow.__new__(MODULE.LiveWindow)
        window._prepared_profile = None
        window.firmware = firmware
        window.overrides = {"width": 128}
        window.generation = 3
        window.stop = mock.Mock()
        window.root = mock.Mock()
        window.pending_key_releases = {"5": "callback"}
        window.keyboard_bits = {"5": 15}
        window.keyboard_sources = {"5"}
        window.held = {15: {"5"}}
        window.commands = queue.SimpleQueue()
        window.transport = old_transport
        window.worker = old_worker
        window.emulator = old_transport.decoder
        window.emulator.display_snapshot.side_effect = ValueError("no frame")
        window.library = mock.Mock(entries=[])
        window._active_firmware = firmware
        window._active_overrides = {"width": 96}
        window._render_cache = (object(), b"", 1, 1, 1, 1)
        window.qemu = Path("/tmp/qemu-system-arm")
        window.state_dir = Path("/tmp/qemu-state")
        window.persistent_state_enabled = True
        window.experimental_c80 = True
        window.virtual_network_enabled = False
        window._active_virtual_network = False
        window.virtual_network_var = mock.Mock()
        window.network_host_time_enabled = False
        window._active_network_host_time = False
        window.network_host_time_var = mock.Mock()
        window.ui_language = "en"
        window.model = mock.Mock()
        window.device_details = mock.Mock()
        window.status = mock.Mock()

        def create_transport(*_args: object, **_kwargs: object) -> object:
            events.append("create")
            return new_transport

        with mock.patch.object(MODULE, "_prepared_profile_matches",
                               return_value=False), \
             mock.patch.object(MODULE, "detect_profile",
                               return_value=(config, {"width": 128})) as detect, \
             mock.patch.object(MODULE, "app_setting",
                               return_value={"enabled": "test"}) as setting, \
             mock.patch.object(MODULE, "Transport",
                               side_effect=create_transport) as transport, \
             mock.patch.object(MODULE.threading, "Thread",
                               return_value=new_worker):
            window._restart()

        detect.assert_called_once_with(firmware, {"width": 128})
        setting.assert_called_once_with("ma_hw_backend")
        transport.assert_called_once_with(
            window.qemu, firmware, window.state_dir, True, config=config,
            ma_hw_backend={"enabled": "test"}, virtual_cell=None,
        )
        self.assertEqual(
            events, ["interrupt", "join", "close", "create", "start"]
        )
        self.assertIs(window.transport, new_transport)
        self.assertIs(window.emulator, new_transport.decoder)
        self.assertEqual(window.generation, 4)
        window.root.after_cancel.assert_called_once_with("callback")
        self.assertEqual(window.keyboard_bits, {})
        self.assertEqual(window.keyboard_sources, set())
        self.assertEqual(window.held, {})
        window.closing = False
        window.overrides = {"framebuffer_format": "bgr565le"}
        window.commands.put(("framebuffer-format", "bgr565le"))
        window._forward_qemu_keys()
        new_transport.decoder.set_framebuffer_format.assert_called_once_with(
            "bgr565le"
        )
        self.assertEqual(window._active_overrides, window.overrides)


    def test_settings_restart_restores_previous_transport_on_launch_error(self) -> None:
        old_firmware = Path("/tmp/old.bin")
        new_firmware = Path("/tmp/new.bin")
        old_config = SimpleNamespace(
            model="Old", verified_model=None, chipset="MSM5000",
            width=96, height=64,
        )
        new_config = SimpleNamespace(
            model="New", verified_model=None, chipset="MSM5000",
            width=128, height=160,
        )
        restored = mock.Mock(
            config=old_config, decoder=SimpleNamespace(), replay=mock.Mock()
        )
        worker = mock.Mock()
        worker.is_alive.return_value = False

        window = MODULE.LiveWindow.__new__(MODULE.LiveWindow)
        window._prepared_profile = None
        window.firmware = new_firmware
        window.overrides = {"width": 128}
        window._active_firmware = old_firmware
        window._active_overrides = {"width": 96}
        window.generation = 1
        window.stop = mock.Mock()
        window.root = mock.Mock()
        window.pending_key_releases = {}
        window.keyboard_bits = {}
        window.keyboard_sources = set()
        window.held = {}
        window.commands = queue.SimpleQueue()
        window.transport = mock.Mock()
        window.worker = worker
        window.emulator = window.transport.decoder
        window.emulator.display_snapshot.side_effect = ValueError("no frame")
        window.library = mock.Mock(entries=[])
        window._render_cache = None
        window.qemu = Path("/tmp/qemu-system-arm")
        window.state_dir = Path("/tmp/qemu-state")
        window.persistent_state_enabled = True
        window.experimental_c80 = False
        window.virtual_network_enabled = True
        window._active_virtual_network = False
        window.virtual_network_var = mock.Mock()
        window.network_host_time_enabled = False
        window._active_network_host_time = False
        window.network_host_time_var = mock.Mock()
        window.ui_language = "en"
        window.model = mock.Mock()
        window.device_details = mock.Mock()
        window.status = mock.Mock()
        window._save_config = mock.Mock()

        with mock.patch.object(MODULE, "_prepared_profile_matches",
                               return_value=False), \
             mock.patch.object(MODULE, "detect_profile",
                               side_effect=((new_config, {"width": 128}),
                                            (old_config, {"width": 96}))), \
             mock.patch.object(MODULE, "Transport",
                               side_effect=(RuntimeError("launch failed"),
                                            restored)) as transport, \
             mock.patch.object(MODULE.threading, "Thread",
                               return_value=mock.Mock()), \
             mock.patch.object(MODULE.messagebox, "showerror") as showerror:
            window._restart()

        self.assertEqual(window.firmware, old_firmware)
        self.assertEqual(window.overrides, {"width": 96})
        self.assertIs(window.transport, restored)
        self.assertEqual(transport.call_count, 2)
        self.assertEqual(transport.call_args_list[0].kwargs['virtual_cell'],
                         MODULE.virtual_cell_scenario(True))
        self.assertIsNone(transport.call_args_list[1].kwargs['virtual_cell'])
        self.assertFalse(window.virtual_network_enabled)
        window.virtual_network_var.set.assert_called_with(False)
        window._save_config.assert_called_once_with()
        showerror.assert_called_once()


    def test_virtual_network_toggle_saves_only_the_active_mode(self) -> None:
        window = MODULE.LiveWindow.__new__(MODULE.LiveWindow)
        window.transport = object()
        window.virtual_network_enabled = False
        window.virtual_network_var = mock.Mock()
        window.virtual_network_var.get.return_value = True
        window._save_config = mock.Mock()
        window._restart = mock.Mock(side_effect=lambda: setattr(
            window, 'virtual_network_enabled', False))
        window._set_virtual_network()
        window._save_config.assert_not_called()
        window.virtual_network_var.set.assert_called_with(False)
        window._restart = mock.Mock()
        window._set_virtual_network()
        self.assertTrue(window.virtual_network_enabled)
        window._save_config.assert_called_once_with()
        window.virtual_network_var.set.assert_called_with(True)


    def test_uis_idle_observer_requires_one_closed_pair(self) -> None:
        accepted = SimpleNamespace(
            uis_idle_entry_address=0x000CC348,
            uis_idle_body_address=0x000CC4A6,
        )
        self.assertEqual(
            MODULE.qemu_uis_idle_observer_addresses(accepted),
            (0x000CC348, 0x000CC4A6),
        )
        compact = SimpleNamespace(
            uis_idle_entry_address=0x000C1D88,
            uis_idle_body_address=0x000C1E86,
        )
        self.assertEqual(
            MODULE.qemu_uis_idle_observer_addresses(compact),
            (0x000C1D88, 0x000C1E86),
        )
        for delta in (0x8B8, 0x908):
            draw = SimpleNamespace(
                uis_idle_entry_address=0x000F0000,
                uis_idle_body_address=0x000F0000 + delta,
            )
            with self.subTest(delta=delta):
                self.assertEqual(
                    MODULE.qemu_uis_idle_observer_addresses(draw),
                    (0x000F0000, 0x000F0000 + delta),
                )
        for changed in (
                SimpleNamespace(uis_idle_entry_address=None,
                                uis_idle_body_address=0x000CC4A6),
                SimpleNamespace(uis_idle_entry_address=0x000CC349,
                                uis_idle_body_address=0x000CC4A6),
                SimpleNamespace(uis_idle_entry_address=0x000CC348,
                                uis_idle_body_address=0x000CC4A8)):
            with self.subTest(changed=changed):
                self.assertIsNone(MODULE.qemu_uis_idle_observer_addresses(
                    changed
                ))


    def test_rex_idle_candidate_observer_requires_even_address(self) -> None:
        accepted = SimpleNamespace(rex_idle_address=0x000DEF50)
        self.assertEqual(
            MODULE.qemu_rex_idle_candidate_observer_address(accepted),
            0x000DEF50,
        )
        for address in (None, 0, 0x000DEF51, 0x1_0000_0000, True):
            with self.subTest(address=address):
                self.assertIsNone(
                    MODULE.qemu_rex_idle_candidate_observer_address(
                        SimpleNamespace(rex_idle_address=address)
                    )
                )


    def test_invalid_detector_position_fails_closed(self) -> None:
        for position in (None, (0x53, 6, 0), (0x53, 1, 4)):
            with self.subTest(position=position), self.assertRaises(ValueError):
                MODULE.matrix_input_command(self.PROFILE, position, True)
        for senses in ((), (0x0E, 0x0E), (0x0E, 0x0F), (0x0E, 0x10)):
            profile = {**self.PROFILE, "single_key_column_sense": senses}
            with self.subTest(senses=senses), self.assertRaises(ValueError):
                MODULE.matrix_senses(profile)


    def test_transport_prefers_evidenced_sideband_over_matrix_cell(self) -> None:
        producer = {
            "register_width": 1,
            "polarity": "active-low",
            "mask": 0x10,
        }
        packets: list[bytes] = []
        transport = object.__new__(MODULE.Transport)
        transport.matrix_input_profile = self.PROFILE
        transport.matrix_input_sideband_producer = producer
        transport.matrix_held = {}
        transport.sideband_held = set()
        transport.input_socket = SimpleNamespace(sendall=packets.append)
        transport.decoder = SimpleNamespace(
            input_error="",
            _direct_sideband_producer=(
                lambda bit, event: (
                    producer if bit == 7 and event in (None, 0x51) else None
                )
            ),
            _direct_matrix_position=(
                lambda bit, event: (
                    None if event == 0x51 else (0x87, 0, 3)
                )
            ),
        )

        self.assertTrue(transport.can_set_key(7))
        self.assertTrue(transport.can_set_key(7, 0x51))
        self.assertEqual(transport.can_set_key(5, 0x51), user_event_cell(transport, 0x51))
        transport.matrix_input_sideband_producer = None
        self.assertEqual(transport.can_set_key(7, 0x51), user_event_cell(transport, 0x51))
        self.assertFalse(transport.set_key(7, True, 0x51))
        transport.matrix_input_sideband_producer = producer
        self.assertTrue(transport.set_key(7, True, 0x51))
        self.assertTrue(transport.set_key(7, False))
        self.assertEqual(
            packets,
            [bytes.fromhex("8001ff10"), bytes.fromhex("80000000")],
        )
        self.assertEqual((transport.sideband_held, transport.matrix_held),
                         (set(), {}))


    def test_input_eof_stops_qemu(self) -> None:
        stop = MODULE.threading.Event()
        input_socket = SimpleNamespace(recv=lambda size: b"")
        transport = object.__new__(MODULE.Transport)
        transport.input_socket = input_socket
        transport.lcd_socket = SimpleNamespace()
        transport.process = SimpleNamespace(poll=lambda: None)
        transport.decoder = SimpleNamespace(input_error="")
        terminated: list[bool] = []
        transport._terminate_process = lambda: terminated.append(True)

        with mock.patch.object(
                MODULE.select, "select",
                return_value=([input_socket], [], [])):
            transport.replay(stop)

        self.assertEqual(transport.decoder.input_error,
                         "QEMU input channel closed")
        self.assertEqual(terminated, [True])


    def test_pause_timer_profile_requires_fixed_helper_and_long_caller(
            self) -> None:
        def thumb_bl(source: int, target: int) -> bytes:
            displacement = (target - source - 4) & 0x7FFFFF
            return MODULE.struct.pack(
                "<2H",
                0xF000 | displacement >> 12 & 0x7FF,
                0xF800 | displacement >> 1 & 0x7FF,
            )

        helper = snippet("test_qemu_input_transport", "pause_timer_profile_code")
        image = bytearray(b"\xff" * 0x800)
        caller, pool, start = 0x100, 0x180, 0x300
        ldr = 0x4800 | (pool - ((caller + 4) & ~3)) // 4
        MODULE.struct.pack_into("<H", image, caller, ldr)
        image[caller + 2:caller + 6] = thumb_bl(caller + 2, start)
        MODULE.struct.pack_into("<I", image, pool, 100_000)
        image[start:start + len(helper)] = helper
        config = SimpleNamespace(load_address=0, flash_size=len(image))

        expected = "4800020:4c4b4:300:3aa"
        self.assertEqual(
            MODULE.qemu_pause_timer_profile(bytes(image), config),
            (expected, None),
        )
        self.assertEqual(MODULE.qemu_pause_timer_profile(
            bytes(image), config, start + len(helper) - 1
        ), (None, "fixed-helper-outside-immutable-nor"))

        MODULE.struct.pack_into("<I", image, pool, 20_000)
        self.assertEqual(
            MODULE.qemu_pause_timer_profile(bytes(image), config),
            (None, "100ms-caller-not-found"),
        )
        MODULE.struct.pack_into("<I", image, pool, 100_000)
        image[start + 0x30] ^= 1
        self.assertEqual(
            MODULE.qemu_pause_timer_profile(bytes(image), config),
            (None, "fixed-helper-shape-mismatch"),
        )
        image[start + 0x30] ^= 1
        image[0x500:0x500 + len(helper)] = helper
        self.assertEqual(
            MODULE.qemu_pause_timer_profile(bytes(image), config),
            (None, "fixed-helper-ambiguous"),
        )


    def test_pause_timer_profile_admits_delay_store_helper(self) -> None:
        from msm5xxx_emulator.detection.devices.boot.rules import DELAY_SIGNATURE
        from msm5xxx_emulator.detection.devices.boot.transport_projection import PAUSE_TIMER_ADDRESS

        def thumb_bl(source: int, target: int) -> bytes:
            displacement = (target - source - 4) & 0x7FFFFF
            return MODULE.struct.pack(
                "<2H",
                0xF000 | displacement >> 12 & 0x7FF,
                0xF800 | displacement >> 1 & 0x7FF,
            )

        image = bytearray(b"\xff" * 0x400)
        start, pool, caller = 0x200, 0x2C0, 0x100
        image[start:start + len(DELAY_SIGNATURE)] = DELAY_SIGNATURE
        store = start + len(DELAY_SIGNATURE)
        bias = (store + 4) & ~3
        imm = (pool - bias) // 4
        MODULE.struct.pack_into("<H", image, store, 0x4F00 | imm)
        MODULE.struct.pack_into("<H", image, store + 2, 0x803C)
        MODULE.struct.pack_into("<2H", image, store + 4, 0xBCF0, 0x4770)
        MODULE.struct.pack_into("<I", image, pool, PAUSE_TIMER_ADDRESS)
        MODULE.struct.pack_into("<H", image, caller, 0x2032)
        image[caller + 2:caller + 6] = thumb_bl(caller + 2, start)
        config = SimpleNamespace(load_address=0, flash_size=len(image))
        end = store + 8
        self.assertEqual(
            MODULE.qemu_pause_timer_profile(bytes(image), config),
            (f"4800020:4c4b4:{start:x}:{end:x}", None),
        )
        image[caller] = 0
        self.assertEqual(
            MODULE.qemu_pause_timer_profile(bytes(image), config),
            (None, "delay-pause-50ms-caller-not-found"),
        )


