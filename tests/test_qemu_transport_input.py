from test_qemu_input_transport import *
from test_qemu_input_transport import _thumb_bl_bytes, _complete_byte_gpio_fixture, _assert_byte_gpio_owners_return


class QEMUInputTransportTests(InputProfile, unittest.TestCase):
    def test_unlabelled_cells_use_the_existing_contact_path_and_release_state(self):
        transport = object.__new__(MODULE.Transport)
        profile = dict(grammar='halfword-five-column-rows-v1', rows=6, columns=5,
            no_key=31, single_key_column_sense=[30, 29, 27, 23, 15],
            row_wire_order=[3, 0, 1, 2, 4, 5], event_codes=[])
        transport.matrix_input_profile = profile
        transport.matrix_held, transport.sideband_held = {}, set()
        transport.decoder = SimpleNamespace(input_error='')
        packets = []
        transport.input_socket = SimpleNamespace(sendall=packets.append)
        for row in range(6):
            for column, sense in enumerate(profile['single_key_column_sense']):
                self.assertTrue(transport.set_matrix_cell(row, column, True))
                self.assertEqual(packets[-1], bytes((0x80, 1, profile['row_wire_order'][row], sense)))
                count = len(packets)
                self.assertTrue(transport.set_matrix_cell(row, column, True))
                self.assertEqual(len(packets), count)
                self.assertFalse(transport.set_matrix_cell((row + 1) % 6, column, True))
                self.assertTrue(transport.set_matrix_cell(row, column, False))
                self.assertEqual(packets[-1], bytes((0x80, 0, 0, 0)))
        for row, column in ((-1, 0), (6, 0), (0, 5), (True, 0)):
            self.assertFalse(transport.set_matrix_cell(row, column, True))
        for pressed in (0, 1, None, 'pressed'):
            self.assertFalse(transport.set_matrix_cell(0, 0, pressed))
        transport.matrix_input_profile = dict(profile,
            grammar='lg-descriptor-low5-6x5-raw-v1', row_order=[3, 0, 1, 2, 4, 5])
        self.assertTrue(transport.set_matrix_cell(0, 2, True))
        self.assertEqual(packets[-1], bytes((0x80, 1, 3, 27)))
        self.assertTrue(transport.set_matrix_cell(0, 2, False))
        self.assertEqual(MODULE.matrix_input_command(transport.matrix_input_profile,
            (ord('1'), 3, 2), True), bytes((0x80, 1, 3, 27)))
        transport.matrix_input_profile['row_order'] = [1, 2, 3, 4, 0, 5]
        for row, wire in enumerate(transport.matrix_input_profile['row_order']):
            self.assertTrue(transport.set_matrix_cell(row, 4, True))
            self.assertEqual(packets[-1], bytes((0x80, 1, wire, 15)))
            self.assertTrue(transport.set_matrix_cell(row, 4, False))
        transport.matrix_input_profile['row_order'] = [0] * 6
        self.assertFalse(transport.set_matrix_cell(0, 0, True))
        transport.matrix_input_profile = profile
        self.assertTrue(transport.set_matrix_cell(0, 0, True))
        transport.matrix_input_profile = None
        self.assertTrue(transport.set_matrix_cell(0, 0, False))
        self.assertEqual(transport.matrix_held, {})
        transport.matrix_input_profile=dict(profile,grammar='descriptor-drive-select-low5-v1',
            event_table=None,event_codes=[],labels_verified=False)
        for row,wire in enumerate(profile['row_wire_order']):
            for column,sense in enumerate(profile['single_key_column_sense']):
                self.assertTrue(transport.set_matrix_cell(row,column,True))
                self.assertEqual(packets[-1],bytes((0x80,1,wire,sense)))
                self.assertTrue(transport.set_matrix_cell(row,column,False))
        transport.matrix_input_profile['row_wire_order']=[0]*6
        self.assertFalse(transport.set_matrix_cell(0,0,True))
        transport.matrix_input_profile = dict(grammar='table-row-halfword-seven-v1',
            rows=7, columns=4, no_key=15, single_key_column_sense=[14, 13, 11, 7],
            row_wire_order=list(range(7)), event_codes=[], labels_verified=False)
        for row in range(7):
            for column, sense in enumerate((14, 13, 11, 7)):
                self.assertTrue(transport.set_matrix_cell(row, column, True))
                self.assertEqual(packets[-1], bytes((0x80, 1, row, sense)))
                self.assertTrue(transport.set_matrix_cell(row, column, False))
        transport.matrix_input_profile['row_wire_order'] = [0] * 7
        self.assertFalse(transport.set_matrix_cell(0, 0, True))
        contact = dict(register=0x03000694, register_width=1, mask=16,
                       polarity='active-low', event=0x51)
        phase_profile = dict(grammar='byte-row-seven-keypad-v1', rows=7, columns=4,
            no_key=15, single_key_column_sense=[14, 13, 11, 7],
            row_wire_order=[1, 2, 3, 4, 5, 6, 0], event_codes=[],
            labels_verified=False, sideband_input=contact)
        transport.matrix_input_profile = phase_profile
        transport.matrix_input_sideband_producer = contact
        for row, wire in enumerate(phase_profile['row_wire_order']):
            for column, sense in enumerate(phase_profile['single_key_column_sense']):
                self.assertTrue(transport.set_matrix_cell(row, column, True))
                self.assertEqual(packets[-1], bytes((0x80, 1, wire, sense)))
                self.assertTrue(transport.set_matrix_cell(row, column, False))
        self.assertTrue(transport.set_key(7, True, 0x51))
        self.assertEqual(packets[-1], bytes((0x80, 1, 255, 16)))
        self.assertTrue(transport.set_key(7, False, 0x51))
        self.assertEqual(packets[-1], bytes((0x80, 0, 0, 0)))


    def test_distributed_sideband_source_admission_and_release(self):
        from copy import deepcopy
        from msm5xxx_emulator.devices.input import InputMixin
        from corpus import firmware_path
        image = firmware_path("SPH-X4500.bin").read_bytes()
        profile, status, _ = MODULE.resolve_distributed_matrix_input(image)
        self.assertEqual(status, "static-candidate")
        config = SimpleNamespace(load_address=0, flash_size=0x400000,
                                 ram_base=0x1000000, ram_size=0x800000,
                                 board_status_input=None)
        prop, reject = MODULE.qemu_distributed_matrix_property(image, config, profile)
        self.assertIsNone(reject)
        self.assertTrue(prop.endswith(":80:10"))
        producer, reject = MODULE.qemu_distributed_sideband_producer(image, config, profile)
        self.assertIsNone(reject)
        for key, value in (("mask", 0x20), ("register_width", True),
                           ("event", 0x52), ("press_callsite", 0x80666)):
            with self.subTest(key=key):
                changed = deepcopy(profile)
                changed["sideband_producers"][0][key] = value
                fallback, reject = MODULE.qemu_distributed_matrix_property(image, config, changed)
                self.assertIsNotNone(reject)
                self.assertEqual(fallback, prop.rsplit(":", 1)[0])
        limited = SimpleNamespace(**vars(config))
        for boundary in (profile["sense_site"] + 4, 0x80668):
            limited.flash_size = boundary
            self.assertIsNone(MODULE.qemu_distributed_sideband_producer(image, limited, profile)[0])
            fallback, reject = MODULE.qemu_distributed_matrix_property(image, limited, profile)
            self.assertIsNotNone(reject)
            self.assertEqual(fallback, prop.rsplit(":", 1)[0])
        transport = object.__new__(MODULE.Transport)
        transport.matrix_input_profile = profile
        transport.matrix_input_sideband_producer = producer
        transport.matrix_held, transport.sideband_held = {}, set()
        transport.decoder = InputMixin()
        transport.decoder.direct_input_profile = None
        transport.decoder.input_error = ""
        packets = []
        transport.input_socket = SimpleNamespace(sendall=packets.append)
        self.assertTrue(transport.can_set_key(7))
        self.assertTrue(transport.set_key(7, True))
        self.assertFalse(transport.set_key(15, True))
        transport.matrix_input_profile = None
        transport.matrix_input_sideband_producer = None
        transport.input_socket = SimpleNamespace(sendall=mock.Mock(side_effect=OSError("send")))
        self.assertFalse(transport.set_key(7, False))
        self.assertEqual(transport.sideband_held, {7})
        transport.input_socket = SimpleNamespace(sendall=packets.append)
        self.assertTrue(transport.set_key(7, False))
        self.assertEqual(packets, [bytes.fromhex("8001ff10"), bytes.fromhex("80000000")])
        self.assertEqual(transport.sideband_held, set())


    def test_gdb_remote_tcp_nodelay_preserves_stream_contract(self):
        from msm5xxx_emulator.qemu.gdb_remote import Remote

        families = [MODULE.socket.AF_INET, MODULE.socket.AF_INET6, None]
        if hasattr(MODULE.socket, "AF_UNIX"):
            families.append(MODULE.socket.AF_UNIX)
        for family in families:
            with self.subTest(family=family):
                sent = []
                incoming = bytearray(b"+$00000000#80")
                option = mock.Mock()
                sock = SimpleNamespace(
                    sendall=sent.append,
                    recv=lambda size: bytes((incoming.pop(0),)),
                )
                if family is not None:
                    sock.family = family
                    sock.setsockopt = option
                remote = Remote(sock)
                self.assertIs(remote.sock, sock)
                self.assertEqual(sent, [])
                if family in (MODULE.socket.AF_INET, MODULE.socket.AF_INET6):
                    option.assert_called_once_with(
                        MODULE.socket.IPPROTO_TCP, MODULE.socket.TCP_NODELAY, 1
                    )
                else:
                    option.assert_not_called()
                self.assertEqual(remote.command("p0"), "00000000")
                self.assertEqual(sent, [b"$p0#a0", b"+"])
                self.assertEqual(incoming, b"")

        failure = OSError("TCP option failed")
        sock = SimpleNamespace(
            family=MODULE.socket.AF_INET,
            setsockopt=mock.Mock(side_effect=failure),
            close=mock.Mock(),
        )
        with self.assertRaises(OSError) as caught:
            Remote(sock)
        self.assertIs(caught.exception, failure)
        sock.close.assert_not_called()


    def test_loop_status_requires_matching_temporary_class_and_preserves_explicit_level(self):
        image = bytes(0x600)
        matrix = dict(grammar='indirect-halfword-loop-six-row-v1',
                      promotion='temporary-evidence-gated',
                      descriptor=0x1000000, queue_sink='0x500')
        candidate = dict(grammar='indirect-halfword-loop-status-events-v1',
                         descriptor=0x1000000, queue_sink=0x500,
                         mask=16, width=2, pointer_offset=4,
                         promotion='temporary-evidence-gated',
                         runtime_admitted=False, default_level=None, physical_role=None)
        helper = MODULE.qemu_halfword_status_property
        with mock.patch.object(INPUT_PROJECTION, 'resolve_indirect_board_status',
                        return_value=(candidate,'static-candidate',[])) as resolver:
            for profile in (None, dict(matrix, promotion=None),
                            dict(matrix, grammar='indirect-halfword-six-row-v1')):
                self.assertEqual(helper(image,0,profile,None),(None,None))
            resolver.assert_not_called()
            self.assertEqual(helper(image,0,matrix,None),
                ('board-status-input=3000720:10:10,board-status-descriptor=1000000',None))
            self.assertEqual(helper(image,0,matrix,None,object()),
                             (None,'conflicting-status-profile'))
            for level in (0,16):
                self.assertEqual(helper(image,0,matrix,level),
                    (f'board-status-input=3000720:10:{level:x},board-status-descriptor=1000000',None))
            for level in (True,False,4,-16,17,16.0,'16'):
                self.assertEqual(helper(image,0,matrix,level),(None,'invalid-level'))
            self.assertEqual(helper(image,0,matrix,16,object()),(None,'conflicting-status-profile'))
            for changed in ({'grammar':'unknown'}, {'grammar':'indirect-halfword-mapped-row-v1'}):
                self.assertEqual(helper(image,0,dict(matrix,**changed),16),
                                 (None,'halfword-matrix-not-admitted'))
            for changed in ({'descriptor':0x1000100},{'descriptor':True},
                            {'descriptor':0x2000000-0x34},{'queue_sink':'0x502'},
                            {'queue_sink':None}):
                self.assertEqual(helper(image,0,dict(matrix,**changed),16),
                                 (None,'matrix-status-mismatch'))
            for changed in ({'grammar':'indirect-halfword-status-events-v1'}, {'mask':4},
                            {'mask':True},{'width':1},{'width':True},{'pointer_offset':8},
                            {'promotion':'accepted'},{'runtime_admitted':True},
                            {'default_level':16},{'physical_role':'fold'}):
                resolver.return_value=(dict(candidate,**changed),'static-candidate',[])
                self.assertEqual(helper(image,0,matrix,16),
                                 (None,'unsupported-loop-status-contract'))
            resolver.return_value=(None,'ambiguous-status-helpers',[])
            self.assertEqual(helper(image,0,matrix,16),(None,'ambiguous-status-helpers'))
        # Proves level16 passes only constructor argument validation. No runtime starts.
        with mock.patch('msm5xxx_emulator.qemu.transport.detect',side_effect=RuntimeError('detect-sentinel')) as detector:
            with self.assertRaisesRegex(RuntimeError,'detect-sentinel'):
                MODULE.Transport(Path('unused'),Path('unused'),experimental_halfword=True,
                                 experimental_status_level=16)
            detector.assert_called_once()
        for options in (dict(experimental_status_level=16),
                        dict(experimental_halfword=True,experimental_status_level=True)):
            with self.assertRaisesRegex(ValueError,'status level requires'):
                MODULE.Transport(Path('unused'),Path('unused'),**options)


    def test_distributed_functional_controls_require_paired_evidence_and_six_row_cells(self):
        from copy import deepcopy

        events = [99,102,49,52,55,42,91,83,50,53,56,48,101,80,51,54,57,35,135,100,82,0,84,85]
        profile = dict(
            grammar='distributed-six-byte-numeric-v1', rows=6, columns=4, no_key=15,
            single_key_column_sense=[14,13,11,7], event_codes=events,
            menu_mapping_status='accepted-provisional', ok_mapping_status='accepted-provisional',
            provisional_mappings={
                0: dict(event=0x5B, rule='same-image-distributed-functional-menu-v1',
                        semantic_status='temporary-evidence-gated-provisional', functional_only=True),
                5: dict(event=0x53, rule='same-image-distributed-functional-confirm-v1',
                        semantic_status='temporary-evidence-gated-provisional', functional_only=True)},
            token_cells=[dict(token=chr(v),event=v,row=events.index(v)%6,column=events.index(v)//6)
                         for v in b'123456789*0#']
                        + [dict(token='M',event=0x5B,row=0,column=1),
                           dict(token='O',event=0x53,row=1,column=1)],
        )
        transport = object.__new__(MODULE.Transport)
        transport.matrix_input_profile = profile
        transport.matrix_held, transport.sideband_held = {}, set()
        transport.decoder = SimpleNamespace(input_error='')
        packets = []
        transport.input_socket = SimpleNamespace(sendall=packets.append)
        for bit,row in ((0,0),(5,1)):
            self.assertTrue(transport.can_set_key(bit))
            self.assertTrue(transport.set_key(bit,True))
            self.assertFalse(transport.set_key(5 if bit==0 else 0,True))
            self.assertTrue(transport.set_key(bit,False))
            self.assertEqual(packets[-2:],[bytes((0x80,1,row,13)),bytes((0x80,0,0,0))])
        self.assertTrue(transport.can_set_key(15))
        self.assertTrue(transport.can_set_key(5,0x35))  # Preserve explicit numeric override.
        for bit,event in ((True,0x53),(False,0x5B),(0,0x53),(5,0x5B),(1,0x53)):
            self.assertEqual(transport.can_set_key(bit, event), user_event_cell(transport, event))
        variants = []
        for field,value in (('rows',7),('rows',6.0),('columns',3),
                            ('menu_mapping_status','rejected'),('ok_mapping_status','rejected')):
            changed=deepcopy(profile);changed[field]=value;variants.append(changed)
        for key in (0,5):
            for field,value in (('event',True),('semantic_status','unverified'),
                                ('functional_only',False),('rule','same-image-mapped-functional-confirm-v1')):
                changed=deepcopy(profile);changed['provisional_mappings'][key][field]=value;variants.append(changed)
            changed=deepcopy(profile);del changed['provisional_mappings'][key];variants.append(changed)
        for token_index in (-1,-2):
            for field,value in (('event',float(profile['token_cells'][token_index]['event'])),
                                ('row',0.0),('column',2)):
                changed=deepcopy(profile);changed['token_cells'][token_index][field]=value;variants.append(changed)
            changed=deepcopy(profile);changed['token_cells'].append(changed['token_cells'][token_index].copy());variants.append(changed)
            changed=deepcopy(profile);changed['token_cells'].pop(token_index);variants.append(changed)
        changed=deepcopy(profile);changed['event_codes'][0]=0x53;variants.append(changed)
        changed=deepcopy(profile);changed['event_codes'][0]=99.0;variants.append(changed)
        changed=deepcopy(profile);changed['event_codes'].pop();variants.append(changed)
        for changed in variants:
            with self.subTest(profile=changed):
                transport.matrix_input_profile=changed
                self.assertFalse(transport.can_set_key(0))
                self.assertFalse(transport.can_set_key(5))
                self.assertTrue(transport.can_set_key(15))
        for cells in (None, [None], profile['token_cells'] + [None],
                      profile['token_cells'] + [{}]):
            transport.matrix_input_profile=dict(profile,token_cells=cells)
            self.assertFalse(transport.can_set_key(0))
            self.assertFalse(transport.can_set_key(5))
            self.assertEqual(transport.can_set_key(15), isinstance(cells,list) and len(cells)>1)
        transport.matrix_input_profile=profile
        transport.input_socket=SimpleNamespace(sendall=lambda packet: (_ for _ in ()).throw(OSError('send-failed')))
        self.assertFalse(transport.set_key(0,True))
        self.assertEqual(transport.matrix_held,{})


    def distributed_navigation_profile(self):
        events = [99,102,49,52,55,42,91,83,50,53,56,48,101,80,51,54,57,35,135,100,82,0,84,85]
        controls = ((0, 'M', 91, 'menu'), (5, 'O', 83, 'confirm'))
        directions = ((1, 'U', 99), (9, 'D', 100), (4, 'L', 101), (6, 'R', 102))
        mappings = {bit: dict(event=raw, rule=f'same-image-distributed-functional-{role}-v1',
                             semantic_status='temporary-evidence-gated-provisional', functional_only=True)
                    for bit, _, raw, role in controls}
        mappings.update({bit: dict(event=raw, rule='same-image-distributed-functional-navigation-v1',
                                  semantic_status='temporary-evidence-gated-provisional', functional_only=True)
                         for bit, _, raw in directions})
        tokens = [(chr(v), v) for v in b'123456789*0#']
        tokens += [(token, raw) for _, token, raw, _ in controls]
        tokens += [(token, raw) for _, token, raw in directions]
        profile = dict(grammar='distributed-six-byte-numeric-v1', rows=6, columns=4, no_key=15,
                       single_key_column_sense=[14,13,11,7], event_codes=events,
                       menu_mapping_status='accepted-provisional', ok_mapping_status='accepted-provisional',
                       navigation_mapping_status='accepted-provisional', provisional_mappings=mappings,
                       control_consumer=dict(grammar='distributed-queued-direct-word-controls-v1',
                                             confirm_handler=0x6400, confirm_status=0x1003500,
                                             global_word=0x1003100),
                       navigation_consumer=dict(grammar='distributed-menu-grid-navigation-v1',
                                                handler=0x6400, status=0x1003500,
                                                global_word=0x1003100, grid_stride=3),
                       token_cells=[dict(token=t,event=v,row=events.index(v)%6,column=events.index(v)//6)
                                    for t,v in tokens])
        return profile, events, directions


    def test_distributed_navigation_pair_preserves_controls_and_numeric_fallback(self):
        from copy import deepcopy

        profile, events, directions = self.distributed_navigation_profile()
        t = object.__new__(MODULE.Transport)
        t.matrix_input_profile = profile
        t.matrix_held, t.sideband_held = {}, set()
        t.decoder = SimpleNamespace(input_error='')
        packets = []
        t.input_socket = SimpleNamespace(sendall=packets.append)
        for bit, _, raw in directions:
            index = events.index(raw)
            self.assertEqual(t._matrix_input_position(bit, None), (raw,index%6,index//6))
            self.assertTrue(t.set_key(bit, True))
            self.assertFalse(t.set_key(0, True))
            self.assertTrue(t.set_key(bit, False))
            self.assertEqual(packets[-2:], [bytes((0x80,1,index%6,[14,13,11,7][index//6])),
                                           bytes((0x80,0,0,0))])
        for bit in (2,3,7,True,False):
            self.assertFalse(t.can_set_key(bit))
        self.assertEqual(t.can_set_key(4, 102), user_event_cell(t, 102))
        self.assertTrue(t.can_set_key(4,53))  # Explicit numeric override stays numeric.
        variants = []
        for field, value in (('navigation_mapping_status','rejected'), ('navigation_consumer',None)):
            changed=deepcopy(profile);changed[field]=value;variants.append(changed)
        for field, value in (('handler',0x6500), ('status',0x1003504), ('global_word',None),
                             ('grid_stride',3.0), ('grammar','unknown')):
            changed=deepcopy(profile);changed['navigation_consumer'][field]=value;variants.append(changed)
        for bit, token, raw in directions:
            changed=deepcopy(profile);del changed['provisional_mappings'][bit];variants.append(changed)
            for field, value in (('event',float(raw)), ('functional_only',1), ('rule','unknown')):
                changed=deepcopy(profile);changed['provisional_mappings'][bit][field]=value;variants.append(changed)
            changed=deepcopy(profile)
            cell=next(c for c in changed['token_cells'] if c['token']==token)
            changed['token_cells'].append(cell.copy());variants.append(changed)
            for field, value in (('row',0.0), ('column',False), ('event',float(raw)),
                                 ('event',53), ('event',83)):
                changed=deepcopy(profile)
                next(c for c in changed['token_cells'] if c['token']==token)[field]=value
                variants.append(changed)
            changed=deepcopy(profile)
            cell=next(c for c in changed['token_cells'] if c['token']==token)
            changed['token_cells'].append(dict(cell,token='junk'));variants.append(changed)
            for field, value in (('row',0.0), ('column',False), ('event',float(raw))):
                changed=deepcopy(profile)
                cell=next(c for c in changed['token_cells'] if c['token']==token)
                changed['token_cells'].append(dict(cell,**{field:value}));variants.append(changed)
        changed=deepcopy(profile);changed['provisional_mappings'][True]=changed['provisional_mappings'].pop(1)
        variants.append(changed)
        for changed in variants:
            with self.subTest(profile=changed):
                t.matrix_input_profile=changed
                self.assertTrue(all(not t.can_set_key(bit) for bit,_,_ in directions))
                self.assertTrue(all(t.can_set_key(bit) for bit in (0,5,15)))
        t.matrix_input_profile=profile
        self.assertTrue(t.set_key(4,True))
        t.matrix_input_profile=variants[0]
        self.assertTrue(t.set_key(4,False))  # Always release the original held cell.
        t.matrix_input_profile=profile
        t.input_socket=SimpleNamespace(sendall=lambda packet: (_ for _ in ()).throw(OSError('send-failed')))
        self.assertFalse(t.set_key(6,True))
        self.assertEqual(t.matrix_held,{})


    def test_distributed_back_rejection_preserves_other_keys_and_release(self):
        from copy import deepcopy

        profile, events, _ = self.distributed_navigation_profile()
        profile.update(back_mapping_status='accepted-provisional',
                       back_consumer=dict(grammar='distributed-saved-menu-back-v1',
                                          handler=0x6400, status=0x1003500,
                                          global_word=0x1003100, history=0x1004000,
                                          comparison_descriptor=0x1005000, saved_menu_comparison=0x1006000))
        profile['provisional_mappings'][2] = dict(
            event=82, rule='same-image-distributed-functional-back-v1',
            semantic_status='temporary-evidence-gated-provisional', functional_only=True)
        cell = dict(token='C',event=82,row=2,column=3)
        profile['token_cells'].append(cell)
        t = object.__new__(MODULE.Transport)
        t.matrix_input_profile = profile
        t.matrix_held, t.sideband_held = {}, set()
        t.decoder = SimpleNamespace(input_error='')
        packets = []
        t.input_socket = SimpleNamespace(sendall=packets.append)
        self.assertEqual(t._matrix_input_position(2,None), (82,2,3))
        self.assertTrue(t.set_key(2,True))
        self.assertTrue(t.set_key(2,False))
        self.assertEqual(packets, [bytes((0x80,1,2,7)),bytes((0x80,0,0,0))])
        self.assertEqual(t.can_set_key(2, 83), user_event_cell(t, 83))
        self.assertTrue(t.can_set_key(2,53))
        variants = []
        for field,value in (('back_mapping_status','rejected'),('back_consumer',None)):
            changed=deepcopy(profile); changed[field]=value; variants.append(changed)
        for field,value in (('handler',0x6500),('status',True),('global_word',0),
                            ('history',0),('history',0x1004002),('comparison_descriptor',4.0),
                            ('saved_menu_comparison',None),('grammar','unknown')):
            changed=deepcopy(profile); changed['back_consumer'][field]=value; variants.append(changed)
        for field,value in (('event',82.0),('functional_only',1),('rule','unknown')):
            changed=deepcopy(profile); changed['provisional_mappings'][2][field]=value; variants.append(changed)
        changed=deepcopy(profile); del changed['provisional_mappings'][2]; variants.append(changed)
        changed=deepcopy(profile); changed['token_cells'].pop(); variants.append(changed)
        for field,value in (('row',2.0),('column',True),('event',82.0),
                            ('event',53),('event',83),('event',99)):
            changed=deepcopy(profile); changed['token_cells'][-1][field]=value; variants.append(changed)
            changed=deepcopy(profile); changed['token_cells'].append(dict(cell,**{field:value})); variants.append(changed)
        changed=deepcopy(profile); changed['token_cells'].append(cell.copy()); variants.append(changed)
        changed=deepcopy(profile); changed['token_cells'].append(dict(cell,token='junk')); variants.append(changed)
        for changed in variants:
            with self.subTest(profile=changed):
                t.matrix_input_profile=changed
                self.assertFalse(t.can_set_key(2))
                self.assertTrue(all(t.can_set_key(bit) for bit in (0,5,15,1,9,4,6)))
        changed=deepcopy(profile); changed['navigation_mapping_status']='rejected'
        t.matrix_input_profile=changed
        self.assertFalse(t.can_set_key(2))
        self.assertTrue(all(t.can_set_key(bit) for bit in (0,5,15)))
        t.matrix_input_profile=profile
        self.assertTrue(t.set_key(2,True))
        t.matrix_input_profile=variants[0]
        self.assertTrue(t.set_key(2,False))
        t.matrix_input_profile=profile
        t.input_socket=SimpleNamespace(sendall=lambda packet: (_ for _ in ()).throw(OSError('send-failed')))
        self.assertFalse(t.set_key(2,True))
        self.assertEqual(t.matrix_held,{})


    def test_distributed_call_is_independent_optional_context_exit(self):
        from copy import deepcopy

        profile, events, _ = self.distributed_navigation_profile()
        profile.update(back_mapping_status='accepted-provisional',
                       back_consumer=dict(grammar='distributed-saved-menu-back-v1',
                                          handler=0x6400, status=0x1003500,
                                          global_word=0x1003100, history=0x1004000,
                                          comparison_descriptor=0x1005000, saved_menu_comparison=0x1006000),
                       call_mapping_status='accepted-provisional',
                       call_consumer=dict(grammar='distributed-queued-context-exit-v1',
                                          handler=0x6400, status=0x1003500,
                                          global_word=0x1003100, event=0x50, request_code=0x32))
        profile['provisional_mappings'][2] = dict(event=82,
            rule='same-image-distributed-functional-back-v1',
            semantic_status='temporary-evidence-gated-provisional', functional_only=True)
        profile['token_cells'].append(dict(token='C', event=82, row=2, column=3))
        profile['provisional_mappings'][3] = dict(event=80,
            rule='same-image-distributed-functional-call-v1',
            semantic_status='temporary-evidence-gated-provisional', functional_only=True)
        cell = dict(token='S', event=80, row=1, column=2)
        profile['token_cells'].append(cell)
        t = object.__new__(MODULE.Transport)
        t.matrix_input_profile = profile
        t.matrix_held, t.sideband_held = {}, set()
        sideband = dict(semantic_key=7, event=81)
        t.matrix_input_sideband_producer = sideband
        t.decoder = SimpleNamespace(input_error='',
            _direct_sideband_producer=lambda bit, event, selected: sideband if bit == 7 else None)
        packets = []
        t.input_socket = SimpleNamespace(sendall=packets.append)
        self.assertEqual(t._matrix_input_position(3,None), (80,1,2))
        self.assertTrue(t.can_set_key(3,80))
        self.assertTrue(t.set_key(3,True))
        self.assertTrue(t.set_key(3,False))
        self.assertEqual(packets, [bytes((0x80,1,1,11)), bytes((0x80,0,0,0))])
        for bit, event in ((0,80),(5,80),(2,80),(1,80),(True,80),(3,83)):
            self.assertEqual(t.can_set_key(bit, event), user_event_cell(t, event))
        variants = []
        for field, value in (('call_mapping_status','rejected'),('call_consumer',None)):
            changed=deepcopy(profile);changed[field]=value;variants.append(changed)
        for field, value in (('handler',0x6500),('handler',True),('status',0),
                             ('global_word',0x1003104),('request_code',0x31),
                             ('request_code',50.0),('event',True),('event',83),
                             ('grammar','unknown')):
            changed=deepcopy(profile);changed['call_consumer'][field]=value;variants.append(changed)
        for field, value in (('event',80.0),('event',True),('functional_only',1),
                             ('rule','unknown'),('semantic_status','unknown')):
            changed=deepcopy(profile);changed['provisional_mappings'][3][field]=value;variants.append(changed)
        changed=deepcopy(profile);del changed['provisional_mappings'][3];variants.append(changed)
        changed=deepcopy(profile);changed['token_cells'].pop();variants.append(changed)
        changed=deepcopy(profile);changed['token_cells'].append(cell.copy());variants.append(changed)
        changed=deepcopy(profile);changed['token_cells'].append(dict(cell,token='junk'));variants.append(changed)
        changed=deepcopy(profile);changed['event_codes'][21]=80;variants.append(changed)
        for field, value in (('row',6),('column',4),('row',1.0),('column',False),
                             ('row',2),('event',80.0),('event',83),('event',82),('event',99)):
            changed=deepcopy(profile);changed['token_cells'][-1][field]=value;variants.append(changed)
            changed=deepcopy(profile);changed['token_cells'].append(dict(cell,**{field:value}));variants.append(changed)
        for changed in variants:
            with self.subTest(profile=changed):
                t.matrix_input_profile=changed
                self.assertFalse(t.can_set_key(3))
                self.assertEqual(t.can_set_key(3, 80), user_event_cell(t, 80))
                self.assertTrue(all(t.can_set_key(bit) for bit in (0,5,15,1,9,4,6,2,7)))
        for field,value in (('rows',7),('columns',3)):
            t.matrix_input_profile=dict(profile,**{field:value})
            self.assertFalse(t.can_set_key(3))
            self.assertTrue(t.can_set_key(15))
        # Call depends on controls, not optional navigation/BACK admission.
        t.matrix_input_profile=dict(profile,navigation_mapping_status='rejected',back_mapping_status='rejected')
        self.assertTrue(t.can_set_key(3))
        t.matrix_input_profile=profile
        self.assertTrue(t.set_key(3,True))
        t.matrix_input_profile=variants[0]
        self.assertTrue(t.set_key(3,False))  # Release cached original physical cell.
        self.assertEqual(t.matrix_held,{})
        t.matrix_input_profile=profile
        t.input_socket=SimpleNamespace(sendall=lambda packet: (_ for _ in ()).throw(OSError('send-failed')))
        self.assertFalse(t.set_key(3,True))
        self.assertEqual(t.matrix_held,{})


    def test_low5_matrix_uses_actual_load_sites_and_scoped_packets(self):
        image = bytearray(0x100)
        image[0x10:0x14] = bytes.fromhex('416b0988')
        image[0x20:0x24] = bytes.fromhex('406b0088')
        config = SimpleNamespace(load_address=0, flash_size=len(image),
                                 ram_base=0x1800000, ram_size=0x800000,
                                 board_status_input=None)
        profile = dict(grammar='lg-descriptor-low5-6x5-raw-v1', rows=6,
                       columns=5, sense_bits=5, no_key=31,
                       row_order=list(range(6)),
                       single_key_column_sense=[30, 29, 27, 23, 15],
                       register=0x300072c, descriptor_pointer=0x1800100,
                       descriptor_mmio_provenance='ROM descriptor initializer',
                       event_sink_validation='validated-raw-enqueue-callsites',
                       timer_bridge={'scanner': 0},
                       global_sense_sites=[0x10], row_sense_sites=[0x20])
        helper = MODULE.qemu_low5_matrix_property
        self.assertEqual(helper(bytes(image), config, profile),
                         ('matrix-low5=1800100:12:22', None))
        self.assertEqual(profile['row_ports'], [0x03000728, 0x03000724])
        self.assertEqual(profile['row_masks'], [31, 0x4000])
        self.assertEqual(profile['row_wire_order'], list(range(6)))
        self.assertEqual(helper(bytes(image), config, dict(profile, row_order=[0] * 6)),
                         (None, 'row-order-unclosed'))
        # This exact descriptor scanner performs two separately decoded row
        # reads; both must be redirected so its row-zero branch sees the same
        # five-bit electrical input as the primary row scan.
        paired_load = 0x80000
        paired_image = bytearray(0x2400)
        for site in (0x82192, 0x822b8, 0x822d4):
            offset = site - paired_load
            paired_image[offset:offset + 4] = snippet('test_qemu_input_transport',
                                                      'sv130_low5_pair_load')
        paired_config = SimpleNamespace(load_address=paired_load,
            flash_size=len(paired_image), ram_base=0x1800000,
            ram_size=0x800000, board_status_input=None)
        paired_profile = dict(profile, function=0x8216c, prologue=0x8216e,
            global_sense_sites=[0x82192], row_sense_sites=[0x822b8, 0x822d4])
        self.assertEqual(helper(bytes(paired_image), paired_config, paired_profile),
            ('matrix-low5=1800100:82194:822ba:822d6', None))
        self.assertEqual(helper(bytes(paired_image), paired_config,
            dict(paired_profile, row_sense_sites=[0x822b8, 0x822d6])),
            (None, 'ambiguous-sense-roles'))
        for changed, reason in (
            ({'descriptor_pointer': 0x2000000}, 'descriptor-outside-ram'),
            ({'timer_bridge': None}, 'unclosed-scanner-profile'),
            ({'single_key_column_sense': [30, 29, 27, 23, 31]}, 'invalid-sense-table'),
            ({'row_sense_sites': [0x20, 0x30]}, 'ambiguous-sense-roles'),
            ({'row_sense_sites': [0x10]}, 'ambiguous-sense-roles'),
            ({'row_sense_sites': [0x100]}, 'sense-outside-primary-nor'),
        ):
            self.assertEqual(helper(bytes(image), config, dict(profile, **changed)),
                             (None, reason))
        image[0x22] ^= 1  # Changed LDRH destination cannot use this native gate.
        self.assertEqual(helper(bytes(image), config, profile),
                         (None, 'sense-load-shape-mismatch'))
        self.assertEqual(helper(bytes(image), config, self.PROFILE), (None, None))
        config.board_status_input = object()
        self.assertEqual(helper(bytes(image), config, profile),
                         (None, 'conflicting-status-profile'))
        # Coexistence requires both the SD810 reader and its shared descriptor.
        image[0x22] ^= 1
        config.board_status_input = SimpleNamespace(
            address=0x3000720, mask=1, default=1)
        sd810 = dict(profile, descriptor_pointer=0x1816618, function=0,
                     timer_bridge={'scanner': 0, 'registration_callsite': 0x13e})
        struct.pack_into('<5H', image, 0x80, 0x6b60, 0x8800, 0x0940, 0xd207, 0x2051)
        for pos in (0x3a, 0x60):
            struct.pack_into('<4H', image, pos, 0x6b40, 0x8800, 0x0940, 0xd200)
        with (mock.patch.object(INPUT_PROJECTION, 'sd810_gpio_board_status_profile',
                                return_value=(0x3000720, 1, 1)),
              mock.patch.object(FirmwareFacts, 'thumb_literal_value', autospec=True,
                                side_effect=lambda *_args: 0x1816618)):
            self.assertEqual(helper(bytes(image), config, sd810),
                             ('matrix-low5=1816618:12:22:3c:62:82', None))
            self.assertEqual(helper(bytes(image), config, profile),
                             (None, 'conflicting-status-profile'))
        with mock.patch.object(INPUT_PROJECTION, 'sd810_gpio_board_status_profile',
                               return_value=None):
            self.assertEqual(helper(bytes(image), config, sd810),
                             (None, 'conflicting-status-profile'))

        transport = object.__new__(MODULE.Transport)
        transport.matrix_input_profile = profile
        transport.matrix_input_sideband_producer = None
        transport.matrix_held, transport.sideband_held = {}, set()
        cells = {0: (9, 5, 3), 1: (133, 2, 0), 5: (141, 3, 4)}
        transport.decoder = SimpleNamespace(input_error='',
            _direct_matrix_position=lambda bit, event: cells.get(bit),
            _direct_sideband_producer=lambda bit, event: None)
        packets = []
        transport.input_socket = SimpleNamespace(sendall=packets.append)
        for bit, row, sense in ((0, 5, 23), (1, 2, 30), (5, 3, 15)):
            self.assertTrue(transport.can_set_key(bit))
            self.assertTrue(transport.set_key(bit, True))
            self.assertFalse(transport.set_key(22, True))  # One held key.
            self.assertTrue(transport.set_key(bit, False))
            self.assertEqual(packets[-2:],
                             [bytes((0x80, 1, row, sense)), bytes((0x80, 0, 0, 0))])
        self.assertFalse(transport.can_set_key(22))
        self.assertFalse(transport.can_set_key(7))
        transport.matrix_input_profile = dict(profile, sd810_end_contact=True)
        self.assertTrue(transport.can_set_key(7, 0x51))
        self.assertEqual(transport.can_set_key(7, 0x0a), user_event_cell(transport, 0x0a))
        self.assertTrue(transport.set_key(7, True))
        self.assertTrue(transport.set_key(7, False))
        self.assertEqual(packets[-2:],
                         [bytes((0x80, 1, 0xff, 0x10)), bytes((0x80, 0, 0, 0))])
        with self.assertRaises(ValueError):
            MODULE.matrix_senses(dict(profile, grammar='direct-low-nibble-6-row-v1'))


    def test_sd840_status_links_gpio_events_to_key_admission(self):
        from corpus import firmware_path
        from msm5xxx_emulator.detection import detect
        from msm5xxx_emulator.devices.input import InputMixin

        class InputProbe(InputMixin):
            pass

        path = firmware_path('LG-SD840-FullDump.bin')
        config = detect(path)
        probe = InputProbe()
        probe.image = path.read_bytes()
        probe.config = config
        probe._init_input_state(config)
        profile = probe.direct_input_profile
        self.assertIsNotNone(profile)
        self.assertTrue(MODULE.qemu_sd840_status_source(probe.image, config, profile))
        changed = bytearray(probe.image)
        reader = profile['timer_bridge']['registration_callsite'] - config.load_address + 0x86
        struct.pack_into('<H', changed, reader + 58, 0x2008)
        self.assertFalse(MODULE.qemu_sd840_status_source(bytes(changed), config, profile))
        changed = bytearray(probe.image)
        from msm5xxx_emulator.detection.registry import device_domain
        _descriptor_mmio_provenance = device_domain('input.descriptor')._descriptor_mmio_provenance
        provenance = _descriptor_mmio_provenance(changed, profile['descriptor_pointer'])
        struct.pack_into('<I', changed, provenance['source'] + 4, 0x03000724)
        self.assertFalse(MODULE.qemu_sd840_status_source(bytes(changed), config, profile))
        config.board_status_input = SimpleNamespace(address=0x3000720, mask=1, default=1)
        prop, reject = MODULE.qemu_low5_matrix_property(probe.image, config, profile)
        self.assertIsNone(reject)
        self.assertTrue(prop.startswith('matrix-low5=181661c:'))


    def test_loop_matrix_property_and_numeric_packets(self):
        image = bytearray(0x100)
        for site in (0x12, 0x22, 0x32):
            image[site-2:site+2] = bytes.fromhex('686b0088')
        for off, port in ((0,0x3000720),(8,0x300072c),(0x20,0x3000728),(0x34,0x300072c)):
            struct.pack_into('<I', image, 0x40+off, port)
        config = SimpleNamespace(flash_size=len(image), ram_base=0x1000000,
                                 ram_size=0x800000, board_status_input=None)
        profile = dict(grammar='indirect-halfword-loop-six-row-v1', rows=6,
                       columns=4, no_key=31, single_key_column_sense=[30,29,27,23],
                       promotion='temporary-evidence-gated',
                       descriptor=0x1000100, copied_descriptor=0x17fe000,
                       descriptor_copy=dict(copy_loop=0x80,source=0x40,target=0x17fe000,size=0x54),
                       contact_site=0x12,presence_site=0x22,sense_site=0x32,
                       token_cells=[dict(event=v,row=i%6,column=i//6)
                                    for i,v in enumerate(b'123456789*0#')])
        helper=MODULE.qemu_halfword_matrix_property
        self.assertEqual(helper(bytes(image),config,profile),
                         ('matrix-halfword-loop=1000100:12:22:32',None))
        self.assertEqual(helper(bytes(image),config,profile,enabled=False),
                         ('matrix-halfword-loop=1000100:12:22:32',None))
        for changed in ({'grammar':'indirect-halfword-six-row-v1'},
                        {'grammar':'indirect-halfword-mapped-row-v1'},
                        {'grammar':'unknown'}, {'promotion':'experimental-only'},
                        {'promotion':None}):
            self.assertEqual(helper(bytes(image),config,dict(profile,**changed),enabled=False),
                             (None,'experimental-only-halfword-profile'))
        for changed,reason in (({'rows':7},'invalid-loop-row-contract'),
                               ({'no_key':15},'invalid-loop-row-contract'),
                               ({'single_key_column_sense':[30,29,27,15]},'invalid-loop-row-contract'),
                               ({'contact_site':0x22},'sense-load-shape-mismatch'),
                               ({'contact_site':True},'sense-load-shape-mismatch'),
                               ({'copied_descriptor':0x1800000},'unclosed-descriptor-copy'),
                               ({'descriptor_copy':None},'unclosed-descriptor-copy')):
            self.assertEqual(helper(bytes(image),config,dict(profile,**changed)),(None,reason))
        image[0x32]^=1
        self.assertEqual(helper(bytes(image),config,profile),(None,'sense-load-shape-mismatch'))
        image[0x32]^=1;image[0x40]^=1
        self.assertEqual(helper(bytes(image),config,profile),(None,'descriptor-port-mismatch'))
        transport=object.__new__(MODULE.Transport)
        transport.matrix_input_profile=profile
        transport.matrix_held,transport.sideband_held={},set()
        transport.decoder=SimpleNamespace(input_error='')
        packets=[];transport.input_socket=SimpleNamespace(sendall=packets.append)
        for i,bit in enumerate(range(11,23)):
            self.assertTrue(transport.can_set_key(bit))
            self.assertTrue(transport.set_key(bit,True))
            self.assertFalse(transport.set_key(12 if bit==11 else 11,True))
            self.assertTrue(transport.set_key(bit,False))
            self.assertEqual(packets[-2:],[bytes((0x80,1,i%6,[30,29][i//6])),bytes((0x80,0,0,0))])
        for bit in range(11): self.assertFalse(transport.can_set_key(bit))
        for event in (0x51,0x53,0x54): self.assertEqual(transport.can_set_key(1, event), user_event_cell(transport, event))
        profile['token_cells'].append(dict(profile['token_cells'][0]))
        self.assertFalse(transport.can_set_key(11))
        for column,sense in enumerate((30,29,27,23)):
            self.assertEqual(MODULE.matrix_input_command(profile,(49,5,column),True),bytes((0x80,1,5,sense)))
        with self.assertRaises(ValueError): MODULE.matrix_input_command(profile,(49,6,0),True)


    def test_mapped_physical_menu_requires_closed_mapping_and_unique_cell(self):
        from copy import deepcopy

        events = [0, 0, 0, 103, 84, 85, 100, 42, 55, 52, 49, 80, 101, 91,
                  48, 56, 53, 50, 82, 138, 99, 35, 57, 54, 51, 0, 102, 83]
        profile = dict(
            grammar='indirect-halfword-mapped-row-v1', rows=7, columns=4,
            no_key=15, single_key_column_sense=[14, 13, 11, 7], event_codes=events,
            menu_mapping_status='accepted-provisional',
            provisional_mappings={0: dict(
                event=0x5B, rule='same-image-mapped-physical-menu-v1',
                semantic_status='temporary-evidence-gated-provisional',
                physical_only=True)},
            token_cells=[dict(token=chr(event), event=event,
                              row=events.index(event) % 7,
                              column=events.index(event) // 7)
                         for event in b'123456789*0#']
                        + [dict(token='M', event=0x5B, row=6, column=1)],
        )
        transport = object.__new__(MODULE.Transport)
        transport.matrix_input_profile = profile
        transport.matrix_held, transport.sideband_held = {}, set()
        transport.decoder = SimpleNamespace(input_error='')
        packets = []
        transport.input_socket = SimpleNamespace(sendall=packets.append)
        self.assertTrue(transport.can_set_key(0))
        self.assertTrue(transport.can_set_key(0, 0x5B))
        self.assertTrue(transport.set_key(0, True))
        self.assertTrue(transport.set_key(0, False))
        self.assertEqual(packets, [bytes((0x80, 1, 6, 13)), bytes((0x80, 0, 0, 0))])
        self.assertEqual(transport.matrix_held, {})
        for bit in range(1, 11):
            self.assertFalse(transport.can_set_key(bit))
        self.assertFalse(transport.can_set_key(False))
        # A user-entered event byte still reaches its one ROM table cell.
        self.assertTrue(transport.can_set_key(0, 0x53))
        mutations = []
        for field, value in (('menu_mapping_status', 'rejected'),
                             ('provisional_mappings', {}),
                             ('grammar', 'distributed-six-byte-numeric-v1')):
            changed = deepcopy(profile); changed[field] = value; mutations.append(changed)
        for field, value in (('event', 0x53), ('event', True), ('rule', 'unknown'),
                             ('semantic_status', 'unverified'), ('physical_only', False)):
            changed = deepcopy(profile)
            changed['provisional_mappings'][0][field] = value; mutations.append(changed)
        changed = deepcopy(profile); changed['event_codes'][0] = 0x5B; mutations.append(changed)
        changed = deepcopy(profile); changed['event_codes'].pop(); mutations.append(changed)
        changed = deepcopy(profile); changed['token_cells'][-1]['row'] = 5; mutations.append(changed)
        changed = deepcopy(profile); changed['token_cells'].append(dict(changed['token_cells'][-1])); mutations.append(changed)
        changed = deepcopy(profile); changed['token_cells'].pop(); mutations.append(changed)
        for changed in mutations:
            with self.subTest(profile=changed):
                transport.matrix_input_profile = changed
                self.assertFalse(transport.can_set_key(0))
                self.assertEqual(transport.can_set_key(0, 0x5B), user_event_cell(transport, 0x5B))
                self.assertTrue(transport.can_set_key(15))


    def test_mapped_functional_confirm_keeps_seven_row_namespace_and_fallback(self):
        from copy import deepcopy

        events = [0, 0, 0, 103, 84, 85, 100, 42, 55, 52, 49, 80, 101, 91,
                  48, 56, 53, 50, 82, 138, 99, 35, 57, 54, 51, 0, 102, 83]
        profile = dict(
            grammar='indirect-halfword-mapped-row-v1', rows=7, columns=4,
            no_key=15, single_key_column_sense=[14, 13, 11, 7], event_codes=events,
            menu_mapping_status='accepted-provisional',
            ok_mapping_status='accepted-provisional',
            provisional_mappings={
                0: dict(event=0x5B, rule='same-image-mapped-physical-menu-v1',
                        semantic_status='temporary-evidence-gated-provisional',
                        physical_only=True),
                5: dict(event=0x53, rule='same-image-mapped-functional-confirm-v1',
                        semantic_status='temporary-evidence-gated-provisional',
                        functional_only=True)},
            token_cells=[dict(token=chr(event), event=event,
                              row=events.index(event) % 7,
                              column=events.index(event) // 7)
                         for event in b'123456789*0#']
                        + [dict(token='M', event=0x5B, row=6, column=1),
                           dict(token='O', event=0x53, row=6, column=3)],
        )
        transport = object.__new__(MODULE.Transport)
        transport.matrix_input_profile = profile
        transport.matrix_held, transport.sideband_held = {}, set()
        transport.decoder = SimpleNamespace(input_error='')
        packets = []
        transport.input_socket = SimpleNamespace(sendall=packets.append)
        self.assertTrue(transport.can_set_key(5))
        self.assertTrue(transport.can_set_key(5, 0x53))
        self.assertTrue(transport.set_key(5, True))
        self.assertTrue(transport.set_key(5, False))
        self.assertEqual(packets, [bytes((0x80, 1, 6, 7)), bytes((0x80, 0, 0, 0))])
        self.assertEqual(transport.matrix_held, {})
        for bit, event in ((0, 0x53), (5, 0x5B), (1, 0x53), (True, 0x53)):
            self.assertEqual(transport.can_set_key(bit, event), user_event_cell(transport, event))

        variants = []
        for field, value in (('ok_mapping_status', 'rejected'), ('rows', 6),
                             ('columns', 3)):
            changed = deepcopy(profile); changed[field] = value; variants.append(changed)
        for field, value in (('event', True), ('event', 0x54), ('rule', 'unknown'),
                             ('rule', 'same-image-loop-functional-confirm-v1'),
                             ('semantic_status', 'unverified'), ('functional_only', False)):
            changed = deepcopy(profile)
            changed['provisional_mappings'][5][field] = value; variants.append(changed)
        changed = deepcopy(profile); del changed['provisional_mappings'][5]; variants.append(changed)
        changed = deepcopy(profile); changed['event_codes'][0] = 0x53; variants.append(changed)
        changed = deepcopy(profile); changed['event_codes'].pop(); variants.append(changed)
        changed = deepcopy(profile); changed['token_cells'][-1]['row'] = 3; variants.append(changed)
        changed = deepcopy(profile); changed['token_cells'][-1]['column'] = 2; variants.append(changed)
        changed = deepcopy(profile); changed['token_cells'].append(changed['token_cells'][-1].copy()); variants.append(changed)
        changed = deepcopy(profile); changed['token_cells'].pop(); variants.append(changed)
        for changed in variants:
            with self.subTest(profile=changed):
                transport.matrix_input_profile = changed
                self.assertFalse(transport.can_set_key(5))
                self.assertEqual(transport.can_set_key(5, 0x53), user_event_cell(transport, 0x53))
                self.assertTrue(transport.can_set_key(15))
                if len(changed['event_codes']) == 28:
                    self.assertTrue(transport.can_set_key(0))


    def test_loop_functional_confirm_requires_matching_evidence_and_unique_cell(self):
        from copy import deepcopy

        events = [0x51, 0x53, *b'123456789*0#',
                  0x52, 0x54, 0x55, 0x56, 0x57, 0x5B, 0x61, 0x62, 0x63, 0x64]
        profile = dict(
            grammar='indirect-halfword-loop-six-row-v1', rows=6, columns=4, no_key=31,
            event_codes=events, single_key_column_sense=[30, 29, 27, 23],
            ok_mapping_status='accepted-provisional',
            provisional_mappings={5: dict(
                event=0x53, rule='same-image-loop-functional-confirm-v1',
                semantic_status='temporary-evidence-gated-provisional', functional_only=True)},
            token_cells=[dict(token=chr(v), event=v, row=events.index(v) % 6,
                              column=events.index(v) // 6) for v in b'123456789*0#']
                        + [dict(token='O', event=0x53, row=1, column=0)])
        transport = object.__new__(MODULE.Transport)
        transport.matrix_input_profile = profile
        transport.matrix_held, transport.sideband_held = {}, set()
        transport.decoder = SimpleNamespace(input_error='')
        packets = []
        transport.input_socket = SimpleNamespace(sendall=packets.append)
        for override in (None, 0x53):
            self.assertTrue(transport.can_set_key(5, override))
            self.assertTrue(transport.set_key(5, True, override))
            self.assertTrue(transport.set_key(5, False))
            self.assertEqual(packets[-2:], [bytes((0x80, 1, 1, 30)), bytes((0x80, 0, 0, 0))])
        self.assertTrue(transport.can_set_key(5, 0x35))  # Existing manual numeric override.
        for bit, event in ((1, 0x53), (5, 0x54), (5, 83.0), (5, '83')):
            self.assertEqual(transport.can_set_key(bit, event), user_event_cell(transport, event))
        variants = []
        for field, value in (
                ('provisional_mappings', {}), ('ok_mapping_status', 'rejected'),
                ('grammar', 'indirect-halfword-mapped-row-v1'),
                ('grammar', 'distributed-six-byte-numeric-v1'), ('event_codes', None)):
            changed = deepcopy(profile); changed[field] = value; variants.append(changed)
        for field, value in (('rule', 'unproven'), ('event', 0x54),
                             ('semantic_status', 'unproven'), ('functional_only', False)):
            changed = deepcopy(profile)
            changed['provisional_mappings'][5][field] = value
            variants.append(changed)
        for field, value in (('token', '?'), ('row', 2), ('column', 1)):
            changed = deepcopy(profile); changed['token_cells'][-1][field] = value
            variants.append(changed)
        changed = deepcopy(profile); changed['event_codes'][0] = 0x53; variants.append(changed)
        changed = deepcopy(profile); changed['token_cells'].append(changed['token_cells'][-1].copy())
        variants.append(changed)
        for changed in variants:
            with self.subTest(changed=changed):
                transport.matrix_input_profile = changed
                self.assertFalse(transport.can_set_key(5))
                self.assertEqual(transport.can_set_key(5, 0x53), user_event_cell(transport, 0x53))
                self.assertTrue(transport.can_set_key(15))


    def test_automatic_mapped_scan_gates_require_closed_copy_and_mmio_owner(self):
        from copy import deepcopy
        image = bytearray(0x400)
        for site in (0x12, 0x22, 0x32):
            image[site - 2:site + 2] = bytes.fromhex('706b0088')
        image[0x40:0x44] = bytes.fromhex('406a0088')
        descriptor, state = 0x1000628, 0x100221c
        for offset, port in ((8, 0x300072c), (0x24, 0x3000728), (0x34, 0x300072c)):
            struct.pack_into('<I', image, 0x128 + offset, port)
        config = SimpleNamespace(flash_size=len(image), ram_base=0x1000000,
                                 ram_size=0x800000, board_status_input=None,
                                 ready_poll=None, load_address=0)
        gates = dict(grammar='mapped-halfword-contact-status-gates-v1',
                     promotion='temporary-evidence-gated', runtime_admitted=False,
                     physical_role=None, default_level=None,
                     descriptor=descriptor, scanner_state=state, queue_sink=0x60,
                     contact_site=0x32, status_site=0x42,
                     contact_mask=16, status_mask=2, contact_pointer_offset=0x34,
                     configuration_pointer_offset=8, status_pointer_offset=0x24,
                     contact_width=2, status_width=2, status_state_offset=8,
                     status_set_bit_state=0, status_clear_bit_state=1,
                     ram_spans=[[descriptor, 0x38], [state, 0x20], [0x1003000, 4]])
        profile = dict(grammar='indirect-halfword-mapped-row-v1', rows=7,
                       columns=4, no_key=15, single_key_column_sense=[14, 13, 11, 7],
                       descriptor=descriptor, presence_site=0x12, sense_site=0x22,
                       row_select_mask=0x3b03, row_select_bits=[0, 1, 8, 9, 11, 12, 13],
                       queue_sink='0x60', scan_gates=gates,
                       descriptor_copy=dict(descriptor_rom=0x128, descriptor_ram=descriptor,
                                            source=0x100, target=0x1000600, size=0x100))
        helper = MODULE.qemu_halfword_matrix_property
        owner = (0x3000720, 0, 0x20, 0, 0x40, 0xc, 0x8000)
        with mock.patch.object(INPUT_PROJECTION, 'eeprom_gpio_profile', return_value=(owner, None)):
            self.assertEqual(helper(bytes(image), config, profile, enabled=False),
                             ('matrix-halfword=1000628:12:22:3b03,'
                              'experimental-matrix-contact=32:10,'
                              'experimental-matrix-status=42:2,matrix-halfword-electrical=on', None))
            self.assertEqual(helper(bytes(image), config, profile, enabled=True),
                             ('matrix-halfword=1000628:12:22:3b03,matrix-halfword-electrical=on', None))
            # A source-proven lid owner replaces only the status diagnostic.
            from msm5xxx_emulator.core.config import BoardStatusInput
            lid = BoardStatusInput(0x3000728, 2, 2)
            owned = SimpleNamespace(**dict(vars(config), board_status_input=lid))
            closed = deepcopy(profile)
            closed['scan_gates']['status_entry'] = 0x3c
            with mock.patch('msm5xxx_emulator.detection.devices.board_contact.indirect_scanner_at',
                            return_value=(lid, '')) as prove:
                self.assertEqual(helper(bytes(image), owned, closed, enabled=False),
                                 ('matrix-halfword=1000628:12:22:3b03,'
                                  'experimental-matrix-contact=32:10,matrix-halfword-electrical=on', None))
                prove.assert_called_once_with(bytes(image), 0x3c)
                mismatched = deepcopy(closed)
                mismatched['scan_gates']['status_entry'] += 2
                self.assertIsNone(helper(bytes(image), owned, mismatched, enabled=False)[0])
                wrong = SimpleNamespace(**dict(vars(config),
                    board_status_input=BoardStatusInput(0x3000728, 2, 0)))
                self.assertIsNone(helper(bytes(image), wrong, closed, enabled=False)[0])
            with mock.patch('msm5xxx_emulator.detection.devices.board_contact.indirect_scanner_at',
                            return_value=(None, 'unclosed')):
                self.assertIsNone(helper(bytes(image), owned, closed, enabled=False)[0])
            for changed in ({'scan_gates': None}, {'scan_gates': {}}, {'grammar': 'unknown'}):
                self.assertIsNone(helper(bytes(image), config, dict(profile, **changed), enabled=False)[0])
            for changed in ({'contact_mask': True}, {'status_mask': 4},
                            {'scanner_state': 0x1800000}, {'scanner_state': descriptor},
                            {'status_site': 0x32}, {'queue_sink': 0x62},
                            {'physical_role': 'assumed'}, {'runtime_admitted': True},
                            {'ram_spans': None}, {'ram_spans': [[descriptor, 0x38]]},
                            {'ram_spans': [[descriptor, 0x38], [state, 0x20], [True, 4]]},
                            {'ram_spans': [[descriptor, 0x38], [state, 0x20], [0x1003000, 0]]},
                            {'ram_spans': [[descriptor, 0x38], [state, 0x20], [state + 4, 4]]},
                            {'ram_spans': [[descriptor, 0x38], [state, 0x20], [0x1800000, 4]]}):
                bad = deepcopy(profile); bad['scan_gates'].update(changed)
                with self.subTest(gate=changed):
                    self.assertIsNone(helper(bytes(image), config, bad, enabled=False)[0])
            for changed in ({'source': 0x104}, {'size': 0x20}, {'descriptor_ram': descriptor + 4}):
                bad = deepcopy(profile); bad['descriptor_copy'].update(changed)
                self.assertIsNone(helper(bytes(image), config, bad, enabled=False)[0])
            malformed = bytearray(image); malformed[0x42] ^= 1
            self.assertIsNone(helper(bytes(malformed), config, profile, enabled=False)[0])
            self.assertIsNone(helper(bytes(image), SimpleNamespace(**dict(vars(config), load_address=4)), profile, enabled=False)[0])
            bad_port = bytearray(image); struct.pack_into('<I', bad_port, 0x128 + 0x24, 0x300072c)
            self.assertIsNone(helper(bytes(bad_port), config, profile, enabled=False)[0])
            self.assertIsNone(helper(bytes(image), SimpleNamespace(**dict(vars(config), board_status_input=object())), profile, enabled=False)[0])
        for bad_owner in (None, (0x300072a, 0, 0x20, 0, 0x40, 0xc, 0x8000),
                          (0x3000720, 8, 2, 0, 0x40, 0xc, 0x8000),
                          (0x3000720, 0, 0x10, 0, 0x40, 0xc, 0x8000)):
            with self.subTest(owner=bad_owner), mock.patch.object(
                    INPUT_PROJECTION, 'eeprom_gpio_profile', return_value=(bad_owner, None)):
                self.assertIsNone(helper(bytes(image), config, profile, enabled=False)[0])


    def test_halfword_public_key_api_requires_unique_semantic_cell(self):
        transport = object.__new__(MODULE.Transport)
        transport.matrix_input_profile = {
            "grammar": "indirect-halfword-six-row-v1", "rows": 6,
            "no_key": 15, "single_key_column_sense": [14, 13, 11, 7],
            "token_cells": [{"token": "F", "event": 0x54, "row": 4, "column": 3}],
        }
        transport.matrix_held = {}
        transport.sideband_held = set()
        packets = []
        transport.input_socket = SimpleNamespace(sendall=packets.append)
        transport.decoder = SimpleNamespace(input_error="")
        self.assertTrue(transport.can_set_key(1))
        self.assertFalse(transport.can_set_key(2))
        self.assertEqual(transport.can_set_key(2, 0x52), user_event_cell(transport, 0x52))
        self.assertTrue(transport.set_key(1, True))
        self.assertTrue(transport.set_key(1, False))
        self.assertEqual(packets, [bytes((0x80, 1, 4, 7)), bytes((0x80, 0, 0, 0))])
        transport.matrix_input_profile["token_cells"].append(
            {"token": "alias", "event": 0x54, "row": 4, "column": 3})
        self.assertFalse(transport.can_set_key(1))


    def test_mapped_halfword_property_and_numeric_keys_preserve_native_fallback(self):
        image = bytearray(0x100)
        image[0x10:0x14] = image[0x20:0x24] = bytes.fromhex('706b0088')
        config = SimpleNamespace(flash_size=len(image), ram_base=0x1000000,
                                 ram_size=0x800000)
        profile = dict(grammar='indirect-halfword-mapped-row-v1', rows=7,
                       columns=4, no_key=15, single_key_column_sense=[14, 13, 11, 7],
                       descriptor=0x1000628, presence_site=0x12, sense_site=0x22,
                       row_select_mask=0x3b03, row_select_bits=[0, 1, 8, 9, 11, 12, 13],
                       token_cells=[dict(event=event, row=i % 7, column=i // 7)
                                    for i, event in enumerate(b'123456789*0#')])
        helper = MODULE.qemu_halfword_matrix_property
        self.assertEqual(helper(bytes(image), config, profile),
                         ('matrix-halfword=1000628:12:22:3b03,matrix-halfword-electrical=on', None))
        self.assertEqual(helper(bytes(image), config, dict(profile,
                         grammar='indirect-halfword-six-row-v1', rows=6)),
                         ('matrix-halfword=1000628:12:22', None))
        for changed, reason in (
            ({'grammar': 'unknown'}, 'unsupported-halfword-grammar'),
            ({'descriptor': 0x1800000}, 'outside-memory-map'),
            ({'sense_site': 0x23}, 'outside-memory-map'),
            ({'sense_site': True}, 'outside-memory-map'),
            ({'rows': 6}, 'invalid-mapped-row-contract'),
            ({'row_select_mask': 0x13b03}, 'invalid-mapped-row-contract'),
            ({'row_select_mask': 0x3b02}, 'invalid-mapped-row-contract'),
            ({'row_select_bits': [1, 0, 8, 9, 11, 12, 13]}, 'invalid-mapped-row-contract'),
            ({'single_key_column_sense': [14, 13, 11, 15]}, 'invalid-mapped-row-contract'),
            ({'sense_site': 0x12}, 'sense-load-shape-mismatch'),
        ):
            self.assertEqual(helper(bytes(image), config, dict(profile, **changed)),
                             (None, reason))
        image[0x22] ^= 1
        self.assertEqual(helper(bytes(image), config, profile),
                         (None, 'sense-load-shape-mismatch'))
        with mock.patch.object(INPUT_PROJECTION, 'resolve_indirect_board_status') as resolver:
            self.assertEqual(MODULE.qemu_halfword_status_property(b'', 0, profile, 4),
                             (None, 'halfword-matrix-not-admitted'))
            resolver.assert_not_called()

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
            self.assertEqual(packets[-2:], [bytes((0x80, 1, i % 7, [14, 13][i // 7])),
                                           bytes((0x80, 0, 0, 0))])
        for bit in range(11):
            self.assertFalse(transport.can_set_key(bit))
        # Function-key event values never inherit the ring32 key labels.
        profile['token_cells'].append(dict(event=0x54, row=6, column=3))
        self.assertTrue(transport.can_set_key(1, 0x54))  # explicit user event byte
        profile['token_cells'].append(dict(profile['token_cells'][0]))
        self.assertFalse(transport.can_set_key(11))


    def test_ready_poll_property_is_explicit_and_fail_closed(self) -> None:
        compact = {
            "signature": "thumb-lsrs-bhs-pulse-v1",
            "status_address": 0x030007B4,
            "mask": 8,
            "pulse_address": 0x03000600,
            "entries": [0x100],
        }
        control = {
            "signature": "thumb-byte-ready-pulse-control-v1",
            "admission": "temporary-evidence-gated",
            "status_address": 0x03000F14,
            "mask": 8,
            "pulse_address": 0x03000700,
            "control_address": 0x03000F1C,
            "control_value": 0x20,
            "status_read_pc_offset": 4,
            "pulse_set_pc_offset": 0x18,
            "pulse_clear_pc_offset": 0x1C,
            "control_pc_offset": 0x22,
            "entries": [0xD5C],
        }
        control_uart = {
            **control,
            "signature": "thumb-byte-ready-pulse-control-uart-empty-v1",
            "uart_rx_empty_read_pc_offset": 0x96,
        }
        rotated = {
            "signature": "thumb-lsrs-bcc-pulse-rotated-v1",
            "admission": "temporary-evidence-gated",
            "status_address": 0x03000F14,
            "mask": 8,
            "pulse_address": 0x03000700,
            "status_read_pc_offset": 0x10,
            "pulse_set_pc_offset": 0x0C,
            "pulse_clear_pc_offset": 0x0E,
            "entries": [0x1100],
        }
        uart = {
            "signature": "thumb-uart-csr-sr-rx-empty-v1",
            "admission": "temporary-evidence-gated",
            "status_address": 0x030007B4,
            "mask": 8,
            "pulse_address": 0x03000600,
            "status_read_pc_offset": 2,
            "pulse_set_pc_offset": 0x0C,
            "pulse_clear_pc_offset": 0x10,
            "uart_rx_empty_read_pc_offset": 0xA0,
            "entries": [0x2314],
        }
        uart_framed = {
            **uart,
            "uart_rx_empty_frame_read_pc_offset": 0x100,
        }
        lcd = {
            "signature": "thumb-lcd-halfword-busy-clear-v1",
            "admission": "temporary-evidence-gated",
            "status_address": 0x0280000C,
            "mask": 8,
            "command_address": 0x02800008,
            "command_value": 8,
            "status_read_pc_offset": 6,
            "command_write_pc_offset": 4,
            "entries": [0x1B437A],
        }
        self.assertEqual(MODULE.qemu_ready_poll_property(compact), (
            "ready-poll=30007b4:8:3000600:100", None,
        ))
        self.assertEqual(MODULE.qemu_ready_poll_property(control), (
            "ready-poll-control=3000f14:8:3000700:3000f1c:20:d5c:4:18:1c:22",
            None,
        ))
        self.assertEqual(MODULE.qemu_ready_poll_property(control_uart), (
            "ready-poll-control=3000f14:8:3000700:3000f1c:20:d5c:4:18:1c:22:96",
            None,
        ))
        self.assertEqual(MODULE.qemu_ready_poll_property(rotated), (
            "ready-poll=3000f14:8:3000700:1100:10:c:e", None,
        ))
        self.assertEqual(MODULE.qemu_ready_poll_property(uart), (
            "ready-poll=30007b4:8:3000600:2314:2:c:10:a0", None,
        ))
        self.assertEqual(MODULE.qemu_ready_poll_property(uart_framed), (
            "ready-poll=30007b4:8:3000600:2314:2:c:10:a0:100", None,
        ))
        self.assertEqual(MODULE.qemu_ready_poll_property({
            **rotated,
            "signature": "thumb-lsrs-bcc-pulse-rotated-followup-v1",
            "followup_entry": 0x11A8,
            "followup_mask": 1,
        }), (None, "unsupported-signature"))
        self.assertEqual(MODULE.qemu_ready_poll_property(lcd), (
            "lcd-status-poll=280000c:8:2800008:8:1b437a:6:4", None,
        ))
        self.assertEqual(MODULE.qemu_ready_poll_property({
            **compact, "signature": "future-ready-v2",
        }), (None, "unsupported-signature"))
        self.assertEqual(MODULE.qemu_ready_poll_property({
            **compact, "entries": [0x100, 0x200],
        }), ("ready-poll-sites=30007b4:8:3000600:100;200", None))
        self.assertEqual(MODULE.qemu_ready_poll_property({
            **rotated, "entries": [0x100, 0x200],
        }), (None, "ambiguous-entry-count"))
        self.assertEqual(MODULE.qemu_ready_poll_property({
            **compact, "entries": [0x100, 0x100],
        }), (None, "malformed-entries"))
        self.assertEqual(MODULE.qemu_ready_poll_property({
            **compact, "entries": [0x100 + 2 * index for index in range(9)],
        }), (None, "entry-count-limit"))
        self.assertEqual(MODULE.qemu_ready_poll_property({
            **compact, "entries": (0x100,),
        }), (None, "malformed-entries"))
        self.assertEqual(MODULE.qemu_ready_poll_property({
            **compact, "mask": "8",
        }), (None, "malformed-fields"))
        self.assertEqual(MODULE.qemu_ready_poll_property({
            **control, "admission": "experimental-only",
        }), (None, "unsupported-admission"))
        self.assertEqual(MODULE.qemu_ready_poll_property({
            **rotated, "admission": "experimental-only",
        }), (None, "unsupported-admission"))
        self.assertEqual(MODULE.qemu_ready_poll_property({
            **lcd, "admission": "experimental-only",
        }), (None, "unsupported-admission"))
        self.assertEqual(MODULE.qemu_ready_poll_property({
            **uart, "admission": "experimental-only",
        }), (None, "unsupported-admission"))


    def test_board_revision_property_is_complete_and_fail_closed(self) -> None:
        config = SimpleNamespace(
            board_revision_register=0x0300075C,
            board_revision_value=0x20F5,
        )
        self.assertEqual(MODULE.qemu_board_revision_property(config), (
            "board-revision=300075c:20f5", None,
        ))
        config.board_revision_value = None
        self.assertEqual(MODULE.qemu_board_revision_property(config),
                         (None, "malformed-pair"))
        config.board_revision_register = 0x0300075D
        config.board_revision_value = 0x20F5
        self.assertEqual(MODULE.qemu_board_revision_property(config),
                         (None, "unsupported-register"))
        config.board_revision_register = 0x04000000
        self.assertEqual(MODULE.qemu_board_revision_property(config),
                         (None, "unsupported-register"))


    def test_press_and_release_packets(self) -> None:
        self.assertEqual(MODULE.matrix_senses(self.PROFILE),
                         (0x0E, 0x0D, 0x0B, 0x07))
        self.assertEqual(
            MODULE.matrix_input_command(self.PROFILE, (0x53, 1, 1), True),
            bytes.fromhex("8001010d"),
        )
        self.assertEqual(
            MODULE.matrix_input_command(self.PROFILE, (0x53, 1, 1), False),
            bytes.fromhex("80000000"),
        )


    def test_gui_preserves_one_debounce_window_between_key_edges(self) -> None:
        window = MODULE.LiveWindow.__new__(MODULE.LiveWindow)
        window.closing = False
        window.root = mock.Mock()
        window.transport = mock.Mock()
        window._matrix_session = mock.Mock()
        window.commands = queue.SimpleQueue()
        window.commands.put((15, True))
        window.commands.put((15, False))

        window._forward_qemu_keys()

        window._matrix_session.set_key.assert_called_once_with(15, True)
        window.root.after.assert_called_once_with(20, window._forward_qemu_keys)
        window._forward_qemu_keys()
        self.assertEqual(
            window._matrix_session.set_key.call_args_list,
            [mock.call(15, True), mock.call(15, False)],
        )


    def test_active_low_sideband_packets_fail_closed(self) -> None:
        producer = {
            "register_width": 1,
            "polarity": "active-low",
            "mask": 0x10,
        }
        self.assertEqual(
            MODULE.sideband_input_command(producer, True),
            bytes.fromhex("8001ff10"),
        )
        self.assertEqual(
            MODULE.sideband_input_command(producer, False),
            bytes.fromhex("80000000"),
        )
        for changed in (
                {**producer, "mask": 0x0F},
                {**producer, "mask": 0x30},
                {**producer, "polarity": "active-high"}):
            with self.subTest(producer=changed), self.assertRaises(ValueError):
                MODULE.sideband_input_command(changed, True)


    def test_legacy_state_import_reads_copy_only(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            seed = b"\xff" * 0x1000
            state = root / "legacy.json"
            flash = MODULE.NORFlash(seed, state)
            flash.program(0x20, b"\xaa")
            flash.save()
            original = state.read_bytes()

            imported, loaded = MODULE.load_legacy_nor_state(seed, (state,))
            self.assertTrue(loaded)
            self.assertEqual(imported[0x20], 0xAA)
            self.assertEqual(state.read_bytes(), original)

            raw = root / "legacy.bin"
            raw.write_bytes(b"\x55" * 8)
            self.assertEqual(
                MODULE.load_legacy_raw_state(b"\xff" * 8, raw),
                (b"\x55" * 8, True),
            )

            self.assertTrue(MODULE.migrate_erased_raw_state(raw, 8, 16))
            backup = root / "legacy.bin.pre-00000008"
            self.assertEqual(raw.read_bytes(), b"\x55" * 8 + b"\xff" * 8)
            self.assertEqual(backup.read_bytes(), b"\x55" * 8)
            self.assertFalse(MODULE.migrate_erased_raw_state(raw, 8, 16))
            raw.write_bytes(b"\x44" * 8)
            with self.assertRaisesRegex(ValueError, "backup mismatch"):
                MODULE.migrate_erased_raw_state(raw, 8, 16)
            self.assertEqual(backup.read_bytes(), b"\x55" * 8)

            prefixed = root / "legacy-prefix.bin"
            prefixed.write_bytes(b"\x66" * 8)
            self.assertTrue(MODULE.migrate_erased_raw_state(
                prefixed, 8, 16, prepend=True,
            ))
            self.assertEqual(prefixed.read_bytes(), b"\xff" * 8 + b"\x66" * 8)


    def test_primary_loader_uses_zero_based_sliced_seed_and_guest_ranges(
            self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original = root / "firmware.bin"
            prefix = b"capture-header"
            seed = bytes(range(0x30))
            trailer = b"ram-snapshot-trailer"
            original.write_bytes(prefix + seed + trailer)

            primary_raw = root / "primary.raw"
            primary_raw.write_bytes(seed)
            arguments = MODULE.raw_loader_arguments(
                primary_raw, 0x10, root, size=0x20, exclude=(0x08, 0x10)
            )
            entries = {}
            for argument in arguments[1::2]:
                path_text, address_text = argument.split(",addr=", 1)
                path = Path(path_text.removeprefix("loader,file="))
                address = int(address_text.split(",", 1)[0], 16)
                entries[address] = path.read_bytes()

            self.assertEqual(entries, {
                0x00: seed[0x00:0x08],
                0x10: seed[0x10:0x20],
            })
            self.assertNotEqual(original.read_bytes()[0], seed[0])
            emitted = b"".join(entries.values())
            self.assertNotIn(prefix, emitted)
            self.assertNotIn(trailer, emitted)


    def test_c80_route_requires_explicit_closed_candidate(self) -> None:
        status = 0x03000C80
        candidate = {
            "signature": "static-c80-controller-callback-v1",
            "controller_class":
                "legacy-c80-index1e-delta5-controller-candidate-v1",
            "accepted": True,
            "active": False,
            "vector": 0x18,
            "vector_target": 0x01000000,
            "status": status,
            "status_banks": (status, status + 4),
            "enable": status + 0x14,
            "mask": 0x0200,
            "clear_banks": (status, status + 4),
            "controller_write_banks": (status + 0x14, status + 0x18),
            "controller_aperture": (status, status + 0x1A),
            "wrapper_file_offset": 0x1000,
            "wrapper_validation_size": 0x284,
            "handler_slot": 0x01001000,
            "handler_file_offset": 0x2000,
            "handler_validation_size": 0x100,
            "callback_slot": 0x01002000,
            "callback_file_offset": 0x3000,
            "callback_delta": 5,
            "callback_validation_size": 68,
        }
        config = SimpleNamespace(
            rex_static_controller_candidate=candidate,
            load_address=0, flash_size=0x10000,
            ram_base=0x01000000, ram_size=0x10000,
            rex_tick_address=None, rex_irq_wrapper_address=None,
            rex_irq_handler_address=None, rex_irq_handler_slot=None,
            rex_irq_callback_slot=None, rex_irq_status_address=None,
            rex_irq_enable_address=None, rex_irq_arm_address=None,
            rex_irq_mask=0,
        )

        self.assertIsNone(MODULE.c80_rex_irq_profile(config, False))
        self.assertEqual(
            MODULE.c80_rex_irq_profile(config, True),
            "3000c80:3000c94:200:4c4b40:1000000:1000:1001000:"
            "2000:100:1002000:3000",
        )
        candidate.update({
            "promotion": "temporary-evidence-gated",
            "status_bank_count": 2,
            "group_row_size": 10,
            "pending_read_semantics": "latched-read",
            "pending_ack_semantics": "write-one-to-clear",
            "time_tick_status_bank": status,
            "time_tick_clear_bank": status,
            "time_tick_mask": 0x0200,
        })
        self.assertEqual(
            MODULE.c80_rex_irq_profile(config, False),
            MODULE.c80_rex_irq_profile(config, True),
        )
        candidate["group_row_size"] = 12
        self.assertEqual(
            MODULE.c80_rex_irq_profile(config, False),
            MODULE.c80_rex_irq_profile(config, True),
        )
        candidate["group_row_size"] = 11
        self.assertIsNone(MODULE.c80_rex_irq_profile(config, False))
        candidate["group_row_size"] = 10
        candidate["time_tick_mask"] = 0x0100
        self.assertIsNone(MODULE.c80_rex_irq_profile(config, False))
        candidate["time_tick_mask"] = 0x0200
        candidate["wrapper_validation_size"] = config.flash_size
        self.assertIsNone(MODULE.c80_rex_irq_profile(config, True))
        candidate["wrapper_validation_size"] = 0x284
        candidate["callback_slot"] += 2
        self.assertIsNone(MODULE.c80_rex_irq_profile(config, True))
        candidate["callback_slot"] = 0x01802000
        candidate["handler_slot"] = 0x01801000
        candidate["vector_target"] = 0x01800000
        config.ram_base = 0x01000000
        config.ram_size = 0x01000000
        self.assertEqual(
            MODULE.c80_rex_irq_profile(config, True),
            "3000c80:3000c94:200:4c4b40:1800000:1000:1801000:"
            "2000:100:1802000:3000",
        )
        candidate["vector_target"] = 0x02000000
        self.assertIsNone(MODULE.c80_rex_irq_profile(config, True))

        # Closed FB0 auto-admits the same profile as the explicit arm.
        status = 0x03000FB0
        candidate.update({
            "signature": "static-fb0-controller-callback-v1",
            "controller_class": "legacy-fb0-index1b-delta5-controller-candidate-v1",
            "promotion": "experimental-only",
            "vector_target": 0x01800000,
            "status": status, "enable": status + 0x14,
            "status_banks": (status, status + 4),
            "clear_banks": (status, status + 4),
            "controller_write_banks": (status + 0x14, status + 0x18),
            "controller_aperture": (status, status + 0x1A),
            "time_tick_status_bank": status, "time_tick_clear_bank": status,
            "time_tick_control_address": 0x030006E0,
            "handler_validation_size": 0x182,
        })
        self.assertEqual(
            MODULE.c80_rex_irq_profile(config, False),
            MODULE.c80_rex_irq_profile(config, True),
        )
        self.assertEqual(
            MODULE.c80_rex_irq_profile(config, False),
            "3000fb0:3000fc4:200:4c4b40:1800000:1000:1801000:"
            "2000:182:1802000:3000",
        )
        for key, bad in (("time_tick_control_address", 0x030007A0),
                         ("handler_validation_size", 0x100),
                         ("status_bank_count", 3),
                         ("pending_read_semantics", "read-consume"),
                         ("promotion", "temporary-evidence-gated")):
            with self.subTest(fb0_reject=key):
                original = candidate[key]
                candidate[key] = bad
                self.assertIsNone(MODULE.c80_rex_irq_profile(config, True))
                candidate[key] = original


    def test_c80_overlay_route_emits_runtime_addresses(self) -> None:
        status = 0x03000C80
        candidate = {
            "signature": "static-c80-overlay-controller-callback-v1",
            "controller_class": "legacy-c80-three-bank-group14-v1",
            "accepted": True, "active": False,
            "promotion": "temporary-evidence-gated",
            "vector": 0x18, "vector_target": 0x01200000,
            "status": status,
            "status_banks": (status, status + 4, status + 0x30),
            "enable": status + 0x14, "mask": 0x0200,
            "clear_banks": (status, status + 4, status + 0x4C),
            "controller_write_banks": (
                status + 0x14, status + 0x18, status + 0x44,
            ),
            "controller_aperture": (status, status + 0x4E),
            "status_bank_count": 3, "group_row_size": 14,
            "pending_read_semantics": "latched-read",
            "time_tick_status_bank": status,
            "time_tick_clear_bank": status,
            "time_tick_mask": 0x0200,
            "wrapper_file_offset": 0x4FC0,
            "wrapper_runtime_address": 0x4FC0,
            "wrapper_validation_size": 0x2F8,
            "handler_slot": 0x013466A8,
            "handler_file_offset": 0x7B48E8,
            "handler_runtime_address": 0x03800068,
            "handler_validation_size": 0x1EE,
            "callback_slot": 0x01206B80,
            "callback_file_offset": 0x23440,
            "callback_runtime_address": 0x23440,
            "callback_delta": 5,
            "callback_validation_size": 68,
        }
        config = SimpleNamespace(
            rex_static_controller_candidate=candidate,
            load_address=0, flash_size=0x800000,
            ram_base=0x01000000, ram_size=0x800000,
            linker=SimpleNamespace(
                data_source=0x78F51C, data_target=0x01200000,
                data_size=0x25364,
            ),
            overlays=[SimpleNamespace(
                source=0x7B4880, target=0x03800000, size=0x15A74,
            )],
            rex_tick_address=0xA7E04, rex_irq_wrapper_address=None,
            rex_irq_handler_address=None, rex_irq_handler_slot=None,
            rex_irq_callback_slot=None, rex_irq_status_address=None,
            rex_irq_enable_address=None, rex_irq_arm_address=None,
            rex_irq_mask=0,
        )

        self.assertIsNone(MODULE.c80_rex_irq_profile(config, False))
        self.assertEqual(
            MODULE.c80_rex_irq_profile(config, True),
            "3000c80:3000c94:200:4c4b40:1200000:4fc0:13466a8:"
            "3800068:1ee:1206b80:23440:3",
        )
        config.overlays[0].target += 0x1000
        self.assertIsNone(MODULE.c80_rex_irq_profile(config, True))


    def test_c80_machine_parser_consumes_optional_bank_count(self) -> None:
        source = read_native_source(NATIVE / "msm5xxx-poc.c")
        start = source.index("static void msm5xxx_poc_set_rex_static_c80")
        end = source.index("\nstatic ", start + 1)
        setter = source[start:end]

        self.assertIn("%x:%x%n", setter)
        self.assertIn("consumed >= 0 && !value[consumed]", setter)
        self.assertNotIn("%x%c", setter)


    def test_read_consume_route_requires_copied_vector_relation(self) -> None:
        status = 0x03000620
        candidate = {
            "signature": "static-msm5000-620-controller-callback-v1",
            "controller_class":
                "legacy-msm5000-620-two-bank-read-consume-group10-v1",
            "accepted": True,
            "active": False,
            "promotion": "temporary-evidence-gated",
            "vector": 0x18,
            "vector_target": 0x01100000,
            "vector_copy_source": 0x0039519C,
            "vector_copy_size": 0xE5B0,
            "descriptor_file_offset": 0x003987C4,
            "descriptor_runtime_address": 0x01103628,
            "mask_table": 0x01103310,
            "status": status,
            "status_banks": (status, status + 4),
            "enable": status + 8,
            "mask": 0x0200,
            "mask_set_banks": (status, status + 4),
            "mask_output_banks": (status + 8, status + 0xC),
            "controller_aperture": (status, status + 0x10),
            "group_row_size": 10,
            "pending_read_semantics": "consume-on-read",
            "time_tick_control_address": 0x030006E0,
            "wrapper_file_offset": 0x0024BE14,
            "wrapper_validation_size": 0x234,
            "handler_slot": 0x0118867C,
            "handler_file_offset": 0x00098E04,
            "handler_validation_size": 0x178,
            "callback_slot": 0x0110363C,
            "callback_file_offset": 0x00016B64,
            "callback_delta": 5,
            "callback_validation_size": 68,
        }
        config = SimpleNamespace(
            rex_static_controller_candidate=candidate,
            load_address=0, flash_size=0x400000,
            ram_base=0x01000000, ram_size=0x200000,
            rex_tick_address=None, rex_irq_wrapper_address=None,
            rex_irq_handler_address=None, rex_irq_handler_slot=None,
            rex_irq_callback_slot=None, rex_irq_status_address=None,
            rex_irq_enable_address=None, rex_irq_arm_address=None,
            rex_irq_mask=0,
        )

        self.assertEqual(
            MODULE.read_consume_rex_irq_profile(config, False),
            "3000620:3000628:30006e0:200:4c4b40:1100000:24be14:"
            "118867c:98e04:178:110363c:16b64",
        )
        candidate["promotion"] = "experimental-only"
        self.assertIsNone(MODULE.read_consume_rex_irq_profile(config, False))
        self.assertEqual(
            MODULE.read_consume_rex_irq_profile(config, True),
            "3000620:3000628:30006e0:200:4c4b40:1100000:24be14:"
            "118867c:98e04:178:110363c:16b64",
        )
        candidate["promotion"] = "temporary-evidence-gated"
        candidate.update({
            "controller_class":
                "legacy-msm5000-620-two-bank-read-consume-v1",
            "group_row_size": 12,
        })
        self.assertEqual(
            MODULE.read_consume_rex_irq_profile(config, False),
            "3000620:3000628:30006e0:200:4c4b40:1100000:24be14:"
            "118867c:98e04:178:110363c:16b64",
        )
        candidate.update({
            "controller_class":
                "legacy-msm5000-620-two-bank-read-consume-group10-v1",
            "group_row_size": 10,
            "promotion": "experimental-only",
        })
        candidate["descriptor_runtime_address"] += 4
        self.assertIsNone(
            MODULE.read_consume_rex_irq_profile(config, True)
        )
        candidate["descriptor_runtime_address"] -= 4
        original_copy_size = candidate["vector_copy_size"]
        candidate["vector_copy_size"] = (
            candidate["descriptor_file_offset"]
            - candidate["vector_copy_source"] + 4
        )
        self.assertIsNone(
            MODULE.read_consume_rex_irq_profile(config, True)
        )
        candidate["vector_copy_size"] = original_copy_size
        candidate["promotion"] = "production"
        self.assertIsNone(
            MODULE.read_consume_rex_irq_profile(config, True)
        )
        candidate.update({
            "controller_class":
                "legacy-msm5000-620-two-bank-w1c-8call-v1",
            "promotion": "temporary-evidence-gated",
            "group_row_size": 12,
            "pending_read_semantics": "latched-read",
            "pending_ack_semantics": "write-one-to-clear",
            "clear_banks": (status, status + 4),
        })
        self.assertEqual(
            MODULE.w1c_rex_irq_profile(config),
            "3000620:3000628:30006e0:200:4c4b40",
        )
        candidate.update({
            "controller_class": "legacy-msm5000-620-two-bank-w1c-group10-v1",
            "group_row_size": 10,
            "handler_validation_size": 0x15A,
        })
        self.assertEqual(MODULE.w1c_rex_irq_profile(config),
                         "3000620:3000628:30006e0:200:4c4b40")
        candidate["group_row_size"] = 12
        self.assertIsNone(MODULE.w1c_rex_irq_profile(config))
        candidate["group_row_size"] = 10
        del candidate["pending_ack_semantics"]
        self.assertIsNone(MODULE.w1c_rex_irq_profile(config))


    def test_ma2_loader_patch_preserves_silent_boot_call_contract(self) -> None:
        load = 0x1000
        offset = 0x100
        entry = load + offset
        image = bytes(b"\xff" * 0x1000)
        config = SimpleNamespace(
            ma2_silent_boot_address=entry, load_address=load,
            flash_size=len(image),
        )
        with mock.patch.dict(
                MODULE.ma2_silent_boot_loader_patch.__globals__,
                {"find_ma2_silent_boot_wait": lambda _: offset}):
            result = MODULE.ma2_silent_boot_loader_patch(image, config)
            self.assertIsNotNone(result)
            patch_offset, patch = result
            self.assertEqual((patch_offset, len(patch)), (offset, 8))

            self.assertEqual(patch[:2], bytes.fromhex('0048'))  # load return value
            self.assertEqual(patch[2:4], bytes.fromhex('7047'))
            self.assertEqual(patch[4:], bytes(4))
            self.assertIsNone(MODULE.ma2_silent_boot_loader_patch(
                image, config, offset + len(patch) - 1
            ))
            config.ma2_silent_boot_address += 2
            self.assertIsNone(
                MODULE.ma2_silent_boot_loader_patch(image, config)
            )


class FoldInputTransportTests(unittest.TestCase):
    def test_unclassified_auxiliary_contact_has_independent_native_readback(self):
        transport = MODULE.Transport.__new__(MODULE.Transport)
        transport.config = SimpleNamespace(board_status_input=None)
        transport.matrix_input_profile = dict(grammar='descriptor-row734-low5-6x5-v1',
            auxiliary_status=dict(address=0x03000720, mask=4, level=4, width=2, active_level=0))
        transport.board_status_snapshot = None
        transport.decoder = SimpleNamespace(input_error='')
        transport.input_socket = mock.Mock()
        transport.matrix_held = {('matrix-cell', 1, 2): (0, 1, 2)}
        self.assertFalse(transport.set_auxiliary_input(True))
        packet = bytes((10, 4, 4, 0)) + struct.pack('<III', 0x03000720, 0, 0)
        transport._replay_record(packet)
        self.assertFalse(transport.can_set_fold())
        self.assertTrue(transport.set_auxiliary_input(True))
        self.assertTrue(transport.set_auxiliary_input(False))
        self.assertEqual(transport.input_socket.sendall.call_args_list,
                         [mock.call(bytes((0x81, 0, 0, 0))), mock.call(bytes((0x81, 4, 0, 0)))])
        self.assertEqual(len(transport.matrix_held), 1)
        transport.input_socket.sendall.side_effect = OSError('closed')
        self.assertFalse(transport.set_auxiliary_input(True))
        self.assertIn('closed', transport.decoder.input_error)
        transport.matrix_input_profile['auxiliary_status']['mask'] = 8
        self.assertFalse(transport.set_auxiliary_input(True))


    def test_separate_bit_four_input_preserves_matrix_hold_and_has_no_fold_label(self):
        from msm5xxx_emulator.core.config import BoardStatusInput
        transport = MODULE.Transport.__new__(MODULE.Transport)
        transport.config = SimpleNamespace(board_status_input=None)
        transport.matrix_input_profile = dict(grammar='sparse-halfword-five-row-v1',
            rows=5, columns=4, no_key=15, sense_address=0x0300066c,
            auxiliary_status=dict(address=0x0300066c, mask=16, level=16, width=1, active_level=0))
        transport.board_status_snapshot = None
        transport.decoder = SimpleNamespace(input_error='')
        transport.input_socket = mock.Mock()
        transport.matrix_held = {('matrix-cell', 1, 2): (0, 1, 2)}
        self.assertFalse(transport.set_auxiliary_input(True))
        transport._replay_record(bytes((10, 16, 16, 0)) + struct.pack('<III', 0x0300066c, 0, 0))
        self.assertFalse(transport.can_set_fold())
        self.assertTrue(transport.set_auxiliary_input(True))
        self.assertTrue(transport.set_auxiliary_input(False))
        self.assertEqual(transport.input_socket.sendall.call_args_list,
            [mock.call(bytes((0x81, 0, 0, 0))), mock.call(bytes((0x81, 16, 0, 0)))])
        self.assertEqual(len(transport.matrix_held), 1)
        self.assertFalse(transport.set_auxiliary_input(1))
        transport.config.board_status_input = BoardStatusInput(0x03000720, 1, 1)
        self.assertFalse(transport.set_auxiliary_input(True))
        transport.config.board_status_input = None
        transport.matrix_input_profile = dict(grammar='descriptor-row734-low5-6x5-v1',
            auxiliary_status=dict(address=0x03000720, mask=4, level=4, width=2, active_level=0))
        self.assertFalse(transport.set_auxiliary_input(True))  # Native telemetry still names GPIO66c.


    def test_dispatch_contact_uses_physical_status_input_without_releasing_matrix(self):
        transport = MODULE.Transport.__new__(MODULE.Transport)
        transport.config = SimpleNamespace(board_status_input=None)
        auxiliary = dict(address=0x0300072c, mask=16, level=16, width=2, active_level=0)
        transport.matrix_input_profile = dict(grammar='descriptor-dispatch-six-row-v1',
            rows=6, columns=4, no_key=15, sense_address=0x0300072c, auxiliary_status=auxiliary)
        transport.board_status_snapshot = None
        transport.decoder = SimpleNamespace(input_error='')
        transport.input_socket = mock.Mock()
        transport.matrix_held = {('matrix-cell', 2, 1): (0, 2, 1)}
        self.assertFalse(transport.set_auxiliary_input(True))
        transport._replay_record(bytes((10, 16, 16, 0)) + struct.pack('<III', 0x0300072c, 0, 0))
        self.assertFalse(transport.can_set_fold())
        self.assertTrue(transport.set_auxiliary_input(True))
        self.assertTrue(transport.set_auxiliary_input(False))
        self.assertEqual(transport.input_socket.sendall.call_args_list,
            [mock.call(bytes((0x81, 0, 0, 0))), mock.call(bytes((0x81, 16, 0, 0)))])
        self.assertEqual(len(transport.matrix_held), 1)
        auxiliary['width'] = 1
        self.assertFalse(transport.set_auxiliary_input(True))


    def test_byte_status_endpoint_is_separate_from_matrix_and_sideband(self):
        transport = MODULE.Transport.__new__(MODULE.Transport)
        transport.config = SimpleNamespace(board_status_input=None)
        auxiliary = dict(address=0x03000670, mask=16, level=16, width=1, active_level=0)
        transport.matrix_input_profile = dict(grammar='byte-row-six-keypad-v1',
            rows=6, columns=4, no_key=15, sense_address=0x03000694, auxiliary_status=auxiliary,
            status_input_contract={'grammar':'byte-status-candidate-inputs-v1'})
        transport.board_status_snapshot = None
        transport.decoder = SimpleNamespace(input_error='')
        transport.input_socket = mock.Mock()
        transport.matrix_held = {('matrix-cell', 2, 1): (0, 2, 1)}
        transport._replay_record(bytes((10, 16, 16, 0)) + struct.pack('<III', 0x03000694, 0, 0))
        self.assertFalse(transport.set_auxiliary_input(True))
        transport._replay_record(bytes((10, 16, 16, 0)) + struct.pack('<III', 0x03000670, 0, 0))
        self.assertFalse(transport.can_set_fold())
        self.assertTrue(transport.set_auxiliary_input(True))
        self.assertTrue(transport.set_auxiliary_input(False))
        self.assertEqual(transport.input_socket.sendall.call_args_list,
            [mock.call(bytes((0x81, 0, 0, 0))), mock.call(bytes((0x81, 16, 0, 0)))])
        self.assertEqual(len(transport.matrix_held), 1)
        auxiliary['width'] = 2
        self.assertFalse(transport.set_auxiliary_input(True))
        auxiliary['width'] = 1
        transport.matrix_input_profile['status_input_contract'] = None
        self.assertFalse(transport.set_auxiliary_input(True))


    def test_copied_table_status_remains_unclassified_and_preserves_held_cell(self):
        transport = MODULE.Transport.__new__(MODULE.Transport)
        transport.config = SimpleNamespace(board_status_input=None)
        auxiliary = dict(address=0x0300072c, mask=16, level=16, width=2, active_level=0,
            source='copied-row-bit4-status-v1', candidate_codes=[0x51, 0x5e])
        transport.matrix_input_profile = dict(grammar='table-row-halfword-seven-v1',
            rows=7, columns=4, no_key=15, sense_address=0x0300072c,
            auxiliary_status=auxiliary, status_input_contract={'grammar':'copied-row-bit4-status-v1'})
        transport.board_status_snapshot = None
        transport.decoder = SimpleNamespace(input_error='')
        transport.input_socket = mock.Mock()
        transport.matrix_held = {('matrix-cell', 2, 1): (0, 2, 1)}
        transport._replay_record(bytes((10, 16, 16, 0)) + struct.pack('<III', 0x0300066c, 0, 0))
        self.assertFalse(transport.set_auxiliary_input(True))
        transport._replay_record(bytes((10, 16, 16, 0)) + struct.pack('<III', 0x0300072c, 0, 0))
        self.assertFalse(transport.can_set_fold())
        self.assertTrue(transport.set_auxiliary_input(True))
        self.assertTrue(transport.set_auxiliary_input(False))
        self.assertEqual(transport.input_socket.sendall.call_args_list,
            [mock.call(bytes((0x81, 0, 0, 0))), mock.call(bytes((0x81, 16, 0, 0)))])
        self.assertEqual(len(transport.matrix_held), 1)
        auxiliary['width'] = 1
        self.assertFalse(transport.set_auxiliary_input(True))
        auxiliary['width'] = 2
        transport.matrix_input_profile['status_input_contract'] = None
        self.assertFalse(transport.set_auxiliary_input(True))


    def test_drive_select_status_is_separate_from_five_columns(self):
        transport = MODULE.Transport.__new__(MODULE.Transport)
        transport.config = SimpleNamespace(board_status_input=None)
        auxiliary = dict(address=0x03000720, mask=4, level=4, width=1, active_level=0,
            source='drive-select-bit2-status-v1', candidate_codes=[0x51, 0x75])
        transport.matrix_input_profile = dict(grammar='descriptor-drive-select-low5-v1',
            rows=6, columns=5, no_key=31, sense_address=0x0300072c,
            auxiliary_status=auxiliary, status_input_contract={'grammar':'drive-select-bit2-status-v1'})
        self.assertEqual(transport._auxiliary_input_profile().address, 0x03000720)
        self.assertFalse(transport.can_set_fold())
        transport.matrix_input_profile['sense_address']=0x0300066c
        auxiliary['address']=0x03000660
        self.assertEqual(transport._auxiliary_input_profile().address,0x03000660)
        self.assertFalse(transport.can_set_fold())
        transport.matrix_input_profile['sense_address']=0x0300072c
        auxiliary['address']=0x03000720
        for field,value in (('width',2),('mask',16),('address',0x0300072c)):
            original=auxiliary[field]
            auxiliary[field]=value
            self.assertIsNone(transport._auxiliary_input_profile())
            auxiliary[field]=original
        transport.matrix_input_profile['status_input_contract'] = None
        self.assertIsNone(transport._auxiliary_input_profile())


    def test_sd810_fold_requires_source_closed_event_producer(self) -> None:
        transport = MODULE.Transport.__new__(MODULE.Transport)
        transport.config = SimpleNamespace(model=None, sd810_gpio_profile=(0x03000720, 1, 1), board_status_input=SimpleNamespace(
            address=0x03000720, mask=1, default=1))
        transport.board_status_snapshot = {"level": 1}
        transport.decoder = SimpleNamespace(input_error="")
        transport.input_socket = mock.Mock()
        self.assertFalse(transport.can_set_fold())
        transport._sd810_fold_source_closed = True
        self.assertTrue(transport.can_set_fold())
        self.assertTrue(transport.set_fold(False))
        transport.input_socket.sendall.assert_called_once_with(bytes((0x81, 0, 0, 0)))


    def test_capability_readback_and_key_independence(self) -> None:
        transport = MODULE.Transport.__new__(MODULE.Transport)
        transport.config = SimpleNamespace(board_status_input=SimpleNamespace(
            address=0x03000688, mask=4, default=4))
        transport.board_status_snapshot = None
        transport.decoder = SimpleNamespace(input_error="")
        transport.input_socket = mock.Mock()
        transport.matrix_held = {1: (0, 0)}
        self.assertFalse(transport.set_fold(False))  # Old native: no capability.
        packet = bytes((10, 4, 4, 0)) + struct.pack("<III", 0x03000688, 0, 0)
        transport._replay_record(packet)
        self.assertTrue(transport.can_set_fold())
        self.assertTrue(transport.set_fold(False))
        transport.input_socket.sendall.assert_called_once_with(bytes((0x81, 0, 0, 0)))
        self.assertEqual(transport.matrix_held, {1: (0, 0)})
        self.assertEqual(transport.board_status_snapshot["level"], 4)
        transport._replay_record(bytes((10, 0, 4, 0)) + packet[4:])
        self.assertEqual(transport.board_status_snapshot["level"], 0)
        transport._replay_record(bytes((10, 8, 4, 0)) + packet[4:])
        self.assertEqual(transport.board_status_snapshot["level"], 0)
        self.assertFalse(transport.set_fold(1))


