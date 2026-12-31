"""Synthetic mixed device owners: retain DMD, reject only overlapping NOR."""
import unittest
from unittest.mock import patch
from test_dmd_dual import _image
from msm5xxx_emulator.detection.facts import facts_for, CodeAddress
from msm5xxx_emulator.detection.devices.dmd.dual import find_dmd5000_profile
from msm5xxx_emulator.detection.devices.dmd.coexistence import dmd_source_disjoint_from_nor


class DmdNorCoexistenceTests(unittest.TestCase):
    def test_real_dual_witness_includes_payload_caller_and_literal_pools(self):
        image,(entry,descriptor,payloads,_) = _image()
        normal=find_dmd5000_profile(image)
        witness=find_dmd5000_profile(image,source_witness=True)
        self.assertIsNotNone(witness)
        spans=witness['source_intervals']
        self.assertEqual(normal,{k:v for k,v in witness.items() if k!='source_intervals'})
        for at in (entry,descriptor,*payloads):
            self.assertTrue(any(a<=at<b for a,b in spans))
        facts=facts_for(image)
        caller=next(at for at,target in facts.call_candidates('thumb') if target==entry)
        helper=facts.thumb_call_target(entry+52)
        reader=facts.thumb_call_target(entry+28)
        pool=facts.literal(CodeAddress(entry+22,'thumb')).pool
        for at in (caller,helper,reader,pool):
            self.assertTrue(any(lo<=at<hi for lo,hi in spans))
        for at in (entry,descriptor,payloads[0],payloads[1],caller,helper,reader,pool):
            self.assertFalse(dmd_source_disjoint_from_nor(image,image,{'base':at,'size':1},('dual',)))
        # Select a genuinely disjoint synthetic byte before the first witness,
        # and between witnesses if a gap exists; no blanket owner exclusion.
        a=next(i for i in range(len(image)) if not any(lo<=i<hi for lo,hi in spans))
        self.assertTrue(dmd_source_disjoint_from_nor(image,image,{'base':a,'size':1},('dual',)))
        b=next((i for i in range(max(hi for _,hi in spans),len(image)) if not any(lo<=i<hi for lo,hi in spans)),None)
        if b is not None:
            self.assertTrue(dmd_source_disjoint_from_nor(image,image,{'base':b,'size':1},('dual',)))
        changed=bytearray(image);changed[payloads[0]]^=1
        self.assertEqual(find_dmd5000_profile(bytes(changed)),normal)
        self.assertFalse(dmd_source_disjoint_from_nor(image,bytes(changed),{'base':a,'size':1},('dual',)))

    def test_5100_witness_overlap_and_disjoint_on_both_sides(self):
        image=bytes(0x1000)
        profile={'source_intervals':((0x80,0xa0),(0x300,0x380))}
        with patch('msm5xxx_emulator.detection.devices.dmd.coexistence.find_dmd5100_profile',return_value=(profile,None)):
            self.assertTrue(dmd_source_disjoint_from_nor(image,image,{'base':0x100,'size':0x100},('5100',)))
            self.assertFalse(dmd_source_disjoint_from_nor(image,image,{'base':0x90,'size':0x10},('5100',)))
            self.assertFalse(dmd_source_disjoint_from_nor(image,image,{'base':0x370,'size':0x10},('5100',)))
            # Exact boundary touches are disjoint.
            self.assertTrue(dmd_source_disjoint_from_nor(image,image,{'base':0xa0,'size':0x260},('5100',)))
            self.assertFalse(dmd_source_disjoint_from_nor(image,image,{'base':0x700,'size':0x100},('unknown',)))
        with patch('msm5xxx_emulator.detection.devices.dmd.coexistence.find_dmd5100_profile',return_value=({},None)):
            self.assertFalse(dmd_source_disjoint_from_nor(image,image,{'base':0x100,'size':0x100},('5100',)))
        self.assertTrue(dmd_source_disjoint_from_nor(image,image,{'base':0x80,'size':0x10},()))
