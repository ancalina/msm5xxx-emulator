"""Byte row writer whose two-byte pixels hold left-aligned RGB444.

The matched writer draws its red text as F0 00: pure red with four bits a
colour, but not with five.
"""
from __future__ import annotations





class Row565:
    geometry_source = "runtime:source-row565"
    protocol = "source-row565"
    width,height=128,160
    def __init__(self):
        self.rgb=bytearray(self.width*self.height*3)
        self.seen=bytearray(self.width*self.height)
        self.seen_count=0;self.qualified=False
        self.stage=0;self.pending=None;self.column=None;self.row=None;self.high=None

    def _colour(self,rgb):
        return bytes((rgb>>shift&15)*17 for shift in (12,8,4))

    def write(self,address,size,value):
        if address not in (0x02000000,0x02000002):return False,None
        if size!=1 or not 0<=value<=255:
            self.stage=0;self.pending=self.high=None
            return False,None
        if address==0x02000000:
            self.high=None
            # Stage bits 1 and 2 hold the column and the row, set in either
            # order; 4 is an open pixel run, which ends at the next command.
            stage=self.stage&3
            if value==3:
                self.stage=stage&2;self.pending='column'
            elif value==5:
                self.stage=stage&1;self.pending='row'
            elif value==0x0b and stage==3:
                self.stage=4;self.pending=None
            else:
                self.stage=0;self.pending=None
            return True,None
        if self.pending=='column':
            self.column=value;self.stage|=1 if value<self.width else 0;self.pending=None
            return True,None
        if self.pending=='row':
            self.row=value;self.stage|=2 if value<self.height else 0;self.pending=None
            return True,None
        if self.stage!=4 or self.column is None or self.row is None or self.column>=self.width:
            return True,None
        if self.high is None:
            self.high=value;return True,None
        rgb=(self.high<<8)|value;self.high=None
        pixel=self.row*self.width+self.column;off=pixel*3
        self.rgb[off:off+3]=self._colour(rgb)
        if not self.seen[pixel]:self.seen[pixel]=1;self.seen_count+=1
        self.column+=1
        if not self.qualified and self.seen_count==len(self.seen):
            self.qualified=True
            return True,bytes(self.rgb)
        return True,bytes(self.rgb) if self.qualified else None
