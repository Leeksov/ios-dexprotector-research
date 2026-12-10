#!/usr/bin/env python3
"""Reproducible key extraction for the two white-box AES users in DexProtector ios_runtime.

  WB-1  wb_aes_cbc_decrypt(iv_or_0, in, out, n)  : CBC-decrypt, block = AES-256-Dec_K(M*c), IV = tables[0:16] when arg0==0
  WB-2  wb_aes_kwp_unwrap(in, n, &out, &outlen, tables) : RFC 5649 KWP unwrap with the same block function

Both share one table blob (data["wb_table_ptr"] = decrypted __content9 layer 1). Addresses come from
the build file (tools/locate/locate.py); build 20261106-202612031342: WB-1 0xA6DA4, WB-2 0xC4848.
Method: unicorn emulation + table-fault DFA (byte fault before the last two InvMixColumns),
then input-encoding recovery (linear 128x128 GF(2) matrix M) by querying 128 basis vectors.

usage: python3 wb_extract.py [binary] [tables] [-o wb_keys.json] [--matrix M.txt]
needs: unicorn, pycryptodome
"""
import sys, os, struct, json, itertools, collections, argparse
from Crypto.Cipher import AES

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "locate"))
import dpbuild
from macho import MachO
from uemu import WhiteBox

ap = argparse.ArgumentParser()
ap.add_argument("binary", nargs="?", default=os.environ.get("DP_BIN", os.path.join(HERE, "..", "..", "target", "ios_runtime")))
ap.add_argument("tables", nargs="?", default=os.path.join(HERE, "..", "..", "data", "decrypted", "content9_l1.bin"))
ap.add_argument("-o", "--out", default=os.path.join(HERE, "wb_keys.json"))
ap.add_argument("--matrix", help="also write the 128 input-matrix columns, one hex line each")
ARGS = ap.parse_args()
BI = dpbuild.for_binary(ARGS.binary)
M_ = MachO(open(ARGS.binary, 'rb').read())
T = open(ARGS.tables, 'rb').read()
assert len(T) == BI.val("wb_tables_size"), "tables do not match this build"

# ---------------------------------------------------------------- emulator
def make():
    return WhiteBox(M_, T, BI.sym("wb_aes_cbc_decrypt"), BI.data("wb_table_ptr"),
                    wb2=BI.sym("wb_aes_kwp_unwrap"), imports=BI.imports)
def wb1(mu, data, iv_ptr=0):
    return mu.dec(data, iv_ptr)
def wb2(mu, data):
    return mu.unwrap(data)

# ---------------------------------------------------------------- AES helpers
SB = [0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76]
def _sbox():
    s = [0] * 256; p = q = 1
    while True:
        p = p ^ ((p << 1) & 0xff) ^ (0x1b if p & 0x80 else 0)
        q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 0xff
        if q & 0x80: q ^= 0x09
        s[p] = q ^ ((q << 1 | q >> 7) & 0xff) ^ ((q << 2 | q >> 6) & 0xff) ^ ((q << 3 | q >> 5) & 0xff) ^ ((q << 4 | q >> 4) & 0xff) ^ 0x63
        if p == 1: break
    s[0] = 0x63; return s
SB = _sbox()
def gm(a, b):
    r = 0
    while b:
        if b & 1: r ^= a
        a = ((a << 1) ^ 0x11b) if a & 0x80 else a << 1; b >>= 1
    return r
MC = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]
IMC = [[14, 11, 13, 9], [9, 14, 11, 13], [13, 9, 14, 11], [11, 13, 9, 14]]
xor = lambda a, b: bytes(x ^ y for x, y in zip(a, b))
shiftrows = lambda s: bytes(s[(i + 4 * (i % 4)) % 16] for i in range(16))
def mixcolumns(s):
    return bytes(gm(MC[r][0], s[4*c]) ^ gm(MC[r][1], s[4*c+1]) ^ gm(MC[r][2], s[4*c+2]) ^ gm(MC[r][3], s[4*c+3]) for c in range(4) for r in range(4))
def expand(key):
    Nk = len(key) // 4; w = [list(key[4*i:4*i+4]) for i in range(Nk)]; rc = 1
    for i in range(Nk, 4 * (Nk + 7)):
        t = list(w[i-1])
        if i % Nk == 0: t = [SB[b] for b in t[1:] + t[:1]]; t[0] ^= rc; rc = gm(rc, 2)
        elif Nk > 6 and i % Nk == 4: t = [SB[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i-Nk], t)])
    return [bytes(sum(w[4*r:4*r+4], [])) for r in range(Nk + 7)]

# ---------------------------------------------------------------- DFA
# Table layout (offsets in tables blob):
#   0x00000         16-byte IV (CBC IV used when arg0 == 0)
#   0x00010+j*0x1000 16 x (256 x 128-bit) input tables: external input encoding M + initial AddRoundKey
#   0x10000-0x44000 13 rounds x 16 "type III" 8->32 tables (mixing-bijection removal)
#   0x44000-0x78000 13 rounds x 16 "type II" 8->32 T-boxes (InvSubBytes o InvMixColumns o MB)
#   0x78010-...     nibble XOR tables (4+4 -> 4), final 16 x 8->8 tables at 0x96000
TYPEII = lambda rnd, j: 0x44000 + rnd * 0x4000 + j * 0x400
def dfa_round(mu, IV, rnd, transform, nper=3):
    """Byte-fault the input of type-II table j in round rnd (= a fault before InvMixColumns) and solve
    for the 16 bytes of the key that follows InvSubBytes/InvShiftRows (classic Piret-Quisquater on decrypt)."""
    pairs = []
    for j in range(16):
        addr = TYPEII(rnd, j); orig = T[addr:addr+1024]
        for _ in range(nper):
            x = os.urandom(16); d = os.urandom(1)[0] | 1
            ref = xor(wb1(mu, x), IV)
            mu.poke_table(addr, b''.join(orig[4*(i^d):4*(i^d)+4] for i in range(256)))
            flt = xor(wb1(mu, x), IV); mu.poke_table(addr, orig)
            pairs.append((transform(ref), transform(flt)))
    key = [None] * 16
    for c in range(4):
        pos = [(4*c + 5*r) % 16 for r in range(4)]        # InvShiftRows diagonal
        votes = collections.Counter()
        for a, b in pairs:
            if [i for i in range(16) if a[i] != b[i]] != sorted(pos): continue
            cands = set()
            for jrow in range(4):
                for e in range(1, 256):
                    per = [[k for k in range(256) if SB[a[pos[r]] ^ k] ^ SB[b[pos[r]] ^ k] == gm(IMC[r][jrow], e)] for r in range(4)]
                    if all(per): cands.update(itertools.product(*per))
            votes.update(cands)
        (best, n), = votes.most_common(1)
        for r in range(4): key[pos[r]] = best[r]
    return bytes(key)
def peel(K):   # undo one decryption round with known round key K (Y = MC(SB(SR(P^K))) -> next key appears as plain XOR)
    return lambda P: mixcolumns(bytes(SB[b] for b in shiftrows(xor(P, K))))

def main():
    mu = make(); IV = T[:16]
    K0 = dfa_round(mu, IV, 12, lambda p: p)
    t1 = peel(K0); K1 = dfa_round(mu, IV, 11, t1)
    t2 = lambda p: peel(K1)(t1(p)); K2 = dfa_round(mu, IV, 10, t2)
    key = K0 + K1
    assert expand(key)[2] == K2, "AES-256 key schedule check failed"
    A = AES.new(key, AES.MODE_ECB)
    # input encoding: M(x) = AES256_Enc(WB(x) ^ IV) is linear over GF(2) -> 128 columns
    cols = []
    for i in range(128):
        v = bytearray(16); v[i // 8] = 0x80 >> (i % 8); cols.append(A.encrypt(xor(wb1(mu, bytes(v)), IV)))
    def M(x):
        o = bytes(16)
        for i in range(128):
            if x[i // 8] & (0x80 >> (i % 8)): o = xor(o, cols[i])
        return o
    Dp = lambda c: A.decrypt(M(c))
    def cbc(data, iv=IV):
        out = b''; prev = iv
        for i in range(0, len(data), 16): out += xor(Dp(data[i:i+16]), prev); prev = data[i:i+16]
        return out
    # validation against the emulated white box
    blobs = BI.blobs()
    pairs = dict(blobs[r] for r in ("objc_names", "string_pool", "config", "dart_snapshot") if r in blobs)
    res = {}
    for a, n in pairs.items():
        c = M_.read(a, n); w = wb1(mu, c); assert w == cbc(c), hex(a); res[hex(a)] = w.hex()
    for n in (16, 48, 80):
        r = os.urandom(n); assert wb1(mu, r) == cbc(r)
    # WB-2: RFC5649 unwrap of a test vector wrapped with the model inverse
    MI = None  # inverse not needed for verification of unwrap direction if we wrap via encryption with M^-1;
    # build M^-1 by Gaussian elimination
    rows = [int.from_bytes(c, 'big') for c in cols]
    aug = [[rows[i], 1 << (127 - i)] for i in range(128)]   # treat as rows of M^T
    for c in range(128):
        bit = 1 << (127 - c); p = next(i for i in range(c, 128) if aug[i][0] & bit); aug[c], aug[p] = aug[p], aug[c]
        for i in range(128):
            if i != c and aug[i][0] & bit: aug[i] = [aug[i][0] ^ aug[c][0], aug[i][1] ^ aug[c][1]]
    icols = [aug[i][1].to_bytes(16, 'big') for i in range(128)]   # (M^T)^-1 rows == (M^-1) columns
    def Minv(y):
        o = bytes(16)
        for i in range(128):
            if y[i // 8] & (0x80 >> (i % 8)): o = xor(o, icols[i])
        return o
    assert Minv(M(b'0123456789abcdef')) == b'0123456789abcdef'
    Ep = lambda y: Minv(A.encrypt(y))
    def kwp_wrap(P):
        m = len(P); a = bytes.fromhex('a65959a6') + m.to_bytes(4, 'big'); P += b'\0' * ((-m) % 8)
        if len(P) == 8: return Ep(a + P)
        n = len(P) // 8; R = [P[8*i:8*i+8] for i in range(n)]
        for j in range(6):
            for i in range(n):
                B = Ep(a + R[i]); a = xor(B[:8], (n*j+i+1).to_bytes(8, 'big')); R[i] = B[8:]
        return a + b''.join(R)
    for m in (5, 16, 32, 64):
        P = os.urandom(m); r, o = wb2(mu, kwp_wrap(P)); assert r == 0 and o == P
    ja, jn = blobs["jwe"]
    r, o = wb2(mu, M_.read(ja, jn))                         # what rasp_jwe_build passes
    out = dict(aes256_key=key.hex(), round_keys_dec_order=[K0.hex(), K1.hex(), K2.hex()],
               cbc_iv=IV.hex(), input_encoding_M_columns=[c.hex() for c in cols],
               wb1_known_pairs=res, jwe_blob_unwrap_ret=r)
    json.dump(out, open(ARGS.out, 'w'), indent=1)
    if ARGS.matrix:
        open(ARGS.matrix, 'w').write('\n'.join(c.hex() for c in cols))
    print('AES-256 key :', key.hex()); print('CBC IV      :', IV.hex())
    print('M(x) columns written to wb_keys.json; all WB-1 pairs and WB-2 KWP round-trips verified')
    print('rasp_jwe_build blob @%#x (%d B) unwrap ->' % (ja, jn), 'OK' if r == 0 else 'integrity failure (placeholder data)')
if __name__ == '__main__': main()
