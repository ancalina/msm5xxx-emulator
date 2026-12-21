"""Synthetic device composition and source coverage for watchdog planning."""
import unittest

from msm5xxx_emulator.detection.capabilities import Capability, Decision, Evidence, ResourceClaim, build_machine_plan
from msm5xxx_emulator.detection.facts import bind_facts, fact_scope
from msm5xxx_emulator.detection.image_view import ImageView
from msm5xxx_emulator.detection.registry import device_domain
find_watchdog_profile = device_domain('watchdog.rules').find_watchdog_profile
watchdog_plan = device_domain('watchdog.rules').watchdog_plan
from test_watchdog import fixture


class WatchdogPlanTests(unittest.TestCase):
    def devices(self):
        image, service, _ = fixture()
        profile, reason = find_watchdog_profile(image)
        self.assertIsNotNone(profile, reason)
        return image, service, watchdog_plan(profile, image)

    def test_watchdog_owns_its_byte_without_ready_forwarding(self):
        _, _, watchdog = self.devices()
        claim = watchdog.plan.capabilities[0].claims[0]
        self.assertEqual((claim.start, claim.end, claim.shared_resource,
                          claim.semantics), (0x03000700, 0x03000701, None, None))

    def test_byte_backend_cannot_share_unforwarded_gpio_bits(self):
        _, _, watchdog = self.devices()
        other = Capability('other-input', ('pin-read',),
                           (Evidence('pin-read', 0x80, (0x1400,)),),
                           claims=(ResourceClaim('gpio', 'input', 0x03000700,
                                                 0x03000701, mask=0x80),))
        combined = build_machine_plan((
            Decision('accepted', capability=watchdog.plan.capabilities[0]),
            Decision('accepted', capability=other),
        ))
        self.assertEqual(combined.status, 'conflict')

    def test_prefix_revalidation_retains_missing_source_coverage(self):
        image, service, _ = fixture()
        profile, _ = find_watchdog_profile(bytes(image))
        extended = bytes(image) + bytes(0x100)
        hole = service + 0x20
        view = ImageView.sparse(((0, extended[:hole]),
                                 (hole + 2, extended[hole + 2:])))
        with fact_scope():
            bind_facts(extended, view)
            resolution = watchdog_plan(profile, extended)
        self.assertEqual(resolution.plan.capabilities, ())
        self.assertIn('source not admitted', resolution.decisions[0].reason)
