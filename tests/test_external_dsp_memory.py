"""QDSP memory descriptor and controller-overlay ownership."""
import unittest
from corpus import firmware_path
from msm5xxx_emulator.detection.registry import device_domain
from msm5xxx_emulator.detection.devices.external_bus.observations.dsp import find_dsp_memory

class ExternalDSPMemoryTests(unittest.TestCase):
    def test_descriptor_bounds_and_loaded_source_guards(self):
        rules = device_domain('external_bus.rules')
        projection = device_domain('external_bus.projection')
        for name in (
            'CDM-8615/T111BM1M01_0.174_JTAG/T111BM1M01_0.174_JTAG.bin',
            'CDM-8910/T115VM3M01C2.169_JTAG/T115VM3M01C2.169_JTAG.bin',
            'CDM-8615/T111BW1M06_2.180_JTAG/T111BW1M06_2.180_JTAG.bin',
            'CDM-8910/T115BM3M06_0.194_JTAG/T115BM3M06_0.194_JTAG.bin',
        ):
            with self.subTest(name=name):
                image = firmware_path('incoming-msm5xxx-all-manufacturers-20260726/Audiovox', name).read_bytes()
                dsp = find_dsp_memory(image)
                self.assertIsNotNone(dsp)
                self.assertEqual((dsp['base'], dsp['size']), (0x08000000, 0x1000000))
                profile, _ = rules.detect_external_bus(image, ram_base=0x1000000, ram_size=0x800000)
                result, reason = projection.external_bus_plan(profile, image, 0x1000000, 0x800000, image)
                self.assertIsNone(reason)
                self.assertTrue(dict(result.plan.properties)['external-dsp-memory'])
                self.assertTrue(dict(result.plan.properties)['external-window-08c'])
                for evidence in dsp['evidence'][:3]:
                    changed = bytearray(image); changed[evidence['span'][0]] ^= 1
                    self.assertIsNone(find_dsp_memory(bytes(changed)))
                    _, reason = projection.external_bus_plan(profile, image, 0x1000000, 0x800000, bytes(changed))
                    self.assertEqual(reason, 'loaded-source-guard-mismatch')
        self.assertIsNone(find_dsp_memory(bytes(1024)))
