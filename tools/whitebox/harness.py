"""Interactive white-box harness (used by dfa.py): the in-binary WB-1 / WB-2 on the decrypted tables.

Addresses come from the build file (tools/locate/locate.py), chosen by the sha256 of DP_BIN.
`mu` is a uemu.WhiteBox; mu.mem_write(TB + off, b) patches the table copy in emulator memory.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "locate"))
import dpenv, dpbuild
from macho import MachO
import uemu

BIN = dpenv.BIN
TAB = dpenv.data("decrypted", "content9_l1.bin")
BI = dpbuild.for_binary(BIN)
T = open(TAB, 'rb').read()
TB = uemu.HEAP + 0x1000          # first heap allocation of WhiteBox = the table copy


class _WB(uemu.WhiteBox):
    def mem_write(self, a, b):
        self.e.write(a, b)

    def mem_read(self, a, n):
        return self.e.read(a, n)


def make():
    mu = _WB(MachO(open(BIN, 'rb').read()), T, BI.sym("wb_aes_cbc_decrypt"), BI.data("wb_table_ptr"),
             wb2=BI.sym("wb_aes_kwp_unwrap"), imports=BI.imports)
    assert mu.tb == TB
    return mu


def wb1(mu, data, mode=0):
    return mu.dec(data, mode)


def wb2(mu, data):
    """-> (ret, outlen, out)"""
    r, out = mu.unwrap(data)
    return r, len(out) if out else 0, out or b""


def install_libc(mu):
    """Kept for compatibility: libc imports are modelled by uemu.Image."""
    return None
