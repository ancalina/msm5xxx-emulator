"""Synthetic byte-command NAND identity projection checks."""
from types import SimpleNamespace
import unittest

from msm5xxx_emulator.detection.devices.storage.boot_nand_projection import byte_claims, project


class ByteNandProjectionTests(unittest.TestCase):
    def plan(self, identity=0x12348000):
        parameters = (('cpu', 'arm926,reset-hivecs=on'), ('raw_size', 0x4200),
                      ('main_size', 0x4000), ('high_code_size', 0x2000),
                      ('byte_lcd_ports', (0x30000000, 0x30000080)),
                      ('byte_spare_marker', True), ('identity_status', identity))
        properties = (('bootstrap-nand-main-size', 0x4000),
                      ('bootstrap-nand-lcd-data-port', 0x30000080),
                      ('bootstrap-nand-byte-marker', 1), ('bootstrap-nand-id-status', identity))
        capability = SimpleNamespace(name='high-linked-nand-bootstrap',
            claims=byte_claims((), (0x30000000, 0x30000080)),
            parameters=parameters, properties=properties)
        return SimpleNamespace(capabilities=(capability,))

    def test_projects_code_proven_byte_identity_and_lcd_port(self):
        binding = project(self.plan())
        self.assertIn('bootstrap-nand-id-status=305430528', binding.machine)
        self.assertIn('bootstrap-nand-lcd-data-port=805306496', binding.machine)

    def test_rejects_missing_marker_mode(self):
        plan = self.plan()
        cap = plan.capabilities[0]
        cap.parameters = tuple(p for p in cap.parameters if p[0] != 'byte_spare_marker')
        cap.properties = tuple(p for p in cap.properties if p[0] != 'bootstrap-nand-byte-marker')
        with self.assertRaises(ValueError):
            project(plan)

    def test_rejects_missing_or_incomplete_identity_lanes(self):
        for value in (0, 0x12000000, 0x00008000, 0x92348000, True):
            with self.subTest(identity=value), self.assertRaises(ValueError):
                project(self.plan(value))


if __name__ == '__main__':
    unittest.main()
