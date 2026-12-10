#!/usr/bin/env python3
"""String-less pattern scan over the whole __text (docs/12-coverage.md, section 2).

Disassembles every 4-byte word of __text with capstone twice: on the original bytes
and with the IDB deobfuscation patch log applied (data/idb/patches.json, analysed build
only; the log stores big-endian words). For both it counts:

  system     MRS / MSR / ISB / SVC / HVC / SMC / BRK / UDF / HLT / CLREX / SYS sites
  traps      Mach traps (a negative immediate moved into x16 / w16)
  exclusive  LDAXR / LDXR sites and exclusive-monitor probes (LDAXR, a plain STR to the
             same base register, then STLXR / STXR on that base within 8 instructions)
  constants  hash, Mach-O, code-signature and instruction-encoding constants built with
             MOVZ / MOVN / MOVK / ORR-immediate
  encoded    compares against a value loaded from memory and transformed by EOR / ADD /
             SUB / MVN with known constants (`((x ^ K1) + K2) == C`); the chain is inverted
             to recover the raw value. Loads from sp / x29 (flattening state) are skipped.
             Decoded values are matched against Mach-O load-command ids and magics, and
             byte loads compared with 3 or more distinct trampoline opcode bytes mark a
             function that inspects instruction encodings.

Each hit is mapped to its function (tools/audit/patterns/funcs.py). Library code is
taken from data/audit/library_ranges.json.

    python3 tools/audit/patterns/scan.py [--bin ios_runtime] [--funcs funcs.json] [--out DIR]

Writes <out>/patterns.md and <out>/patterns.json (default $DP_WORK/audit/patterns).
"""
import argparse, bisect, collections, json, os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, TOOLS); sys.path.insert(0, HERE); sys.path.insert(0, os.path.join(TOOLS, "locate"))
import dpenv, dpbuild
import funcs as funclist
from macho import MachO, thin
import capstone

SYS = ("mrs", "msr", "isb", "dsb", "dmb", "svc", "hvc", "smc", "brk", "udf", "hlt", "clrex", "sys", "sysl")
MACHO = {0xFEEDFACF: "MH_MAGIC_64", 0xFEEDFACE: "MH_MAGIC", 0xCAFEBABE: "FAT_MAGIC", 0xBEBAFECA: "FAT_CIGAM",
         0xCFFAEDFE: "MH_CIGAM_64", 0xCAFEBABF: "FAT_MAGIC_64", 0xFADE0CC0: "CSMAGIC_EMBEDDED_SIGNATURE",
         0xFADE0C02: "CSMAGIC_CODEDIRECTORY", 0xFADE7171: "CSMAGIC_EMBEDDED_ENTITLEMENTS",
         0xFADE7172: "CSMAGIC_EMBEDDED_DER_ENTITLEMENTS", 0xFADE0B01: "CSMAGIC_BLOBWRAPPER",
         0xFADE0C01: "CSMAGIC_REQUIREMENTS", 0xFADE0C00: "CSMAGIC_REQUIREMENT", 0xC00CDEFA: "CSMAGIC_EMBEDDED_SIGNATURE (be)",
         0x020CDEFA: "CSMAGIC_CODEDIRECTORY (be)", 0x7171DEFA: "CSMAGIC_EMBEDDED_ENTITLEMENTS (be)",
         0x7271DEFA: "CSMAGIC_EMBEDDED_DER_ENTITLEMENTS (be)", 0x010BDEFA: "CSMAGIC_BLOBWRAPPER (be)",
         0x80000034: "LC_DYLD_CHAINED_FIXUPS", 0x80000033: "LC_DYLD_EXPORTS_TRIE", 0x80000022: "LC_DYLD_INFO_ONLY",
         0x8000001C: "LC_RPATH", 0x80000018: "LC_LOAD_WEAK_DYLIB", 0x80000028: "LC_MAIN", 0x8000001F: "LC_REEXPORT_DYLIB",
         0x80000023: "LC_LOAD_UPWARD_DYLIB"}
INSN = {0xD4200000: "BRK #0", 0xD4200020: "BRK #1", 0xD65F03C0: "RET", 0x58000050: "LDR X16, #8",
        0xD61F0200: "BR X16", 0xD61F0220: "BR X17", 0x58000051: "LDR X17, #8", 0xD503237F: "PACIBSP",
        0xD503233F: "PACIASP", 0xD50323FF: "AUTIBSP", 0xD50323BF: "AUTIASP", 0x9F000000: "ADRP mask",
        0x90000000: "ADRP", 0x90000010: "ADRP X16", 0x90000011: "ADRP X17", 0xFC000000: "B/BL mask",
        0x7C000000: "B/BL mask (no link bit)", 0xFFFFFC1F: "BR/BLR register mask", 0xD61F0000: "BR",
        0xD63F0000: "BLR", 0xD503201F: "NOP", 0xD4000001: "SVC #0", 0xD4001001: "SVC #0x80",
        0xF9400210: "LDR X16, [X16]", 0xD65F0BFF: "RETAA", 0xD65F0FFF: "RETAB", 0xD61F0A1F: "BRAAZ X16",
        0xD63F0A1F: "BLRAAZ", 0xA9BF7BFD: "STP X29, X30, [SP, #-16]!", 0x910003FD: "MOV X29, SP"}
HASH = {0x6A09E667: "SHA-256 H0", 0xBB67AE85: "SHA-256 H1", 0x428A2F98: "SHA-256 K0", 0x71374491: "SHA-256 K1",
        0xC1059ED8: "SHA-224 H0", 0xEDB88320: "CRC32 (reflected)", 0x04C11DB7: "CRC32", 0x82F63B78: "CRC32C (reflected)",
        0x1EDC6F41: "CRC32C", 0x9E3779B1: "xxHash32 P1", 0x9E3779B9: "golden ratio / TEA", 0x85EBCA77: "xxHash32 P2",
        0xC2B2AE3D: "xxHash32 P3", 0x27D4EB2F: "xxHash32 P4", 0x165667B1: "xxHash32 P5", 0x67452301: "MD5/SHA-1 H0",
        0xEFCDAB89: "MD5/SHA-1 H1", 0x98BADCFE: "MD5 H2", 0x5A827999: "SHA-1 K0", 0x6ED9EBA1: "SHA-1 K1",
        0x8F1BBCDC: "SHA-1 K2", 0xCA62C1D6: "SHA-1 K3", 0xD76AA478: "MD5 T1", 0x811C9DC5: "FNV-1a 32 basis",
        0x01000193: "FNV-32 prime", 0x5BD1E995: "Murmur2 m", 0xCC9E2D51: "Murmur3 c1", 0x1B873593: "Murmur3 c2",
        0xE6546B64: "Murmur3 n", 0x85EBCA6B: "Murmur3 fmix1", 0xC2B2AE35: "Murmur3 fmix2", 0x61707865: "ChaCha 'expa'",
        0x3320646E: "ChaCha 'nd 3'", 0x736F6D65: "SipHash", 0x0000FFF1: "Adler-32 modulus"}
HASH64 = {0x9E3779B185EBCA87: "xxHash64 P1", 0xC2B2AE3D27D4EB4F: "xxHash64 P2", 0xCBF29CE484222325: "FNV-1a 64 basis",
          0x100000001B3: "FNV-64 prime", 0x736F6D6570736575: "SipHash k0", 0xC3A5C85C97CB3127: "CityHash k0",
          0x6A09E667F3BCC908: "SHA-512 H0", 0xFF51AFD7ED558CCD: "Murmur3 fmix64", 0xC4CEB9FE1A85EC53: "Murmur3 fmix64 b",
          0x87C37B91114253D5: "Murmur3-128 c1"}
LC = {0x19: "LC_SEGMENT_64", 0x1D: "LC_CODE_SIGNATURE", 0x2C: "LC_ENCRYPTION_INFO_64", 0x21: "LC_ENCRYPTION_INFO",
      0x0C: "LC_LOAD_DYLIB", 0x1B: "LC_UUID", 0x32: "LC_BUILD_VERSION", 0x26: "LC_FUNCTION_STARTS",
      0x02: "LC_SYMTAB", 0x0B: "LC_DYSYMTAB"}
ALLCONST = dict(HASH); ALLCONST.update(MACHO); ALLCONST.update(INSN)
# opcode bytes of hook trampolines (LDR X16/X17 literal, BR X16/X17, ADD, ADRP, LDR, BRK)
OPBYTES = {0x50, 0x51, 0x58, 0xD6, 0x1F, 0x02, 0x91, 0x90, 0xF9, 0xD4}


# ------------------------------------------------------------------ input
class Image:
    def __init__(self, binpath, funcs):
        self.bi = dpbuild.for_binary(binpath)
        self.m = MachO(thin(open(binpath, "rb").read()))
        self.ta, self.ts = self.bi.text
        self.orig = bytes(self.m.read(self.ta, self.ts))
        self.funcs = funcs
        ch = sorted((c[0], c[1], f[0], f[1]) for f in funcs for c in f[2])
        self._ch = ch; self._st = [c[0] for c in ch]
        lib = json.load(open(dpenv.data("audit", "library_ranges.json")))
        self.lib_ranges = [(int(a, 16), int(b, 16), n) for a, b, n in lib["ranges"]] if lib["build"] == self.bi.protector_build else []
        self.lib_rules = lib["name_rules"]

    def patched(self):
        if os.path.abspath(self.bi.path) != os.path.abspath(dpbuild.DEFAULT):
            return None
        d = bytearray(self.orig)
        for e in json.load(open(dpenv.data("idb", "patches.json"))):
            ea = int(e["ea"], 16)
            if self.ta <= ea < self.ta + self.ts:
                d[ea - self.ta:ea - self.ta + 4] = int(e["new"], 16).to_bytes(4, "little")
        return bytes(d)

    def func_of(self, ea):
        i = bisect.bisect_right(self._st, ea) - 1
        if i >= 0 and self._ch[i][0] <= ea < self._ch[i][1]:
            return self._ch[i][2], self._ch[i][3]
        return None, None

    def library(self, ea, name):
        for a, b, n in self.lib_ranges:
            if a <= ea < b:
                return n
        for k, n in self.lib_rules:
            if name and k in name:
                return n
        return None


def disasm(img, data):
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    rows = []
    for off in range(0, len(data) - 3, 4):
        w = data[off:off + 4]; ea = img.ta + off
        ins = next(md.disasm(w, ea), None)
        rows.append((ea, int.from_bytes(w, "little"), ins.mnemonic, ins.op_str) if ins else
                    (ea, int.from_bytes(w, "little"), ".word", ""))
    return rows


# ------------------------------------------------------------------ passes
def ops_of(o):
    return [x.strip() for x in o.split(",")] if o else []


def reg(r):
    if r in ("wzr", "xzr"):
        return "zr"
    return r[1:] if r[:1] in "wx" and r[1:].isdigit() else None


def imm(s):
    s = s.strip()
    if not s.startswith("#"):
        return None
    try:
        return int(s[1:], 0)
    except ValueError:
        return None


def system_pass(img, R):
    cnt = collections.Counter(); sites = collections.defaultdict(list)
    for i, (ea, w, m, o) in enumerate(R):
        if m in SYS:
            key = m if m in ("brk", "udf", "svc", "hlt", "hvc", "smc", "clrex", "isb") else "%s %s" % (m, o)
            cnt[key] += 1
            if m not in ("brk", "udf"):
                sites[m].append(ea)
    sites.setdefault("isb", [])
    pair = collections.Counter()
    for i, (ea, w, m, o) in enumerate(R):
        if m == "brk" and i > 0:
            pair[R[i - 1][2]] += 1
    traps = []
    for ea, w, m, o in R:
        p = ops_of(o)
        if len(p) >= 2 and reg(p[0]) == "16":
            if m == "movn" or (m in ("mov", "movz") and (imm(p[1]) or 0) < 0):
                traps.append(ea)
    return cnt, sites, pair, traps


def exclusive_pass(R):
    lds = []; probes = []
    for i, (ea, w, m, o) in enumerate(R):
        if m not in ("ldaxr", "ldxr"):
            continue
        lds.append(ea)
        base = re.search(r"\[(\w+)", o).group(1)
        plain = False
        for j in range(i + 1, min(i + 9, len(R))):
            m2, o2 = R[j][2], R[j][3]
            b2 = re.search(r"\[(\w+)", o2)
            if m2 in ("str", "strb", "strh", "stur") and b2 and b2.group(1) == base:
                plain = True
            elif m2 in ("stlxr", "stxr") and b2 and b2.group(1) == base:
                if plain:
                    probes.append(ea)
                break
    return lds, probes


def const_pass(R):
    regs = {}; hits = []
    for ea, w, m, o in R:
        p = ops_of(o); val = None; rd = None
        try:
            if m in ("mov", "movz", "movn") and len(p) >= 2 and p[1].startswith("#"):
                rd = p[0]; val = imm(p[1])
                if len(p) == 3:
                    val <<= int(p[2].split("#")[1], 0)
            elif m == "movk" and len(p) >= 2:
                rd = p[0]; sh = int(p[2].split("#")[1], 0) if len(p) > 2 else 0
                val = (regs.get(rd[1:], 0) & ~(0xFFFF << sh)) | (imm(p[1]) << sh)
            elif m in ("orr", "eor", "and") and len(p) == 3 and p[2].startswith("#") and p[1] in ("wzr", "xzr"):
                rd = p[0]; val = imm(p[2])
        except (ValueError, IndexError, TypeError):
            rd = None
        if rd and rd[0] in "wx" and val is not None:
            bits = 32 if rd[0] == "w" else 64
            val &= (1 << bits) - 1
            regs[rd[1:]] = val
            name = HASH64.get(val) if bits == 64 else None
            name = name or ALLCONST.get(val)
            if name:
                hits.append((ea, name, val))
        elif p and p[0][:1] in "wx" and p[0][1:].isdigit():
            regs.pop(p[0][1:], None)
    return hits


def encoded_pass(R, starts):
    """Decoded compares: [(ea, mnemonic, load ea, load text, chain length, compared, raw)]."""
    out = []; const = {}; sym = {}
    nonkill = ("cmp", "ccmp", "cmn", "tst", "str", "strb", "strh", "stp", "stur", "sturb", "sturh", "b", "bl",
               "cbz", "cbnz", "tbz", "tbnz", "ret", "br", "blr")
    for ea, w, m, o in R:
        if ea in starts:
            const.clear(); sym.clear()
        p = ops_of(o)
        d = reg(p[0]) if p else None
        W = (1 << 32) - 1 if p and p[0][:1] == "w" else (1 << 64) - 1

        def val(op):
            v = imm(op)
            if v is not None:
                return v
            r = reg(op)
            return 0 if r == "zr" else const.get(r)
        handled = False
        try:
            if m in ("mov", "movz", "movn") and len(p) >= 2:
                v = imm(p[1])
                if v is not None:
                    if len(p) == 3:
                        v <<= int(p[2].split("#")[1], 0)
                    const[d] = v & W; sym.pop(d, None); handled = True
                elif reg(p[1]) in sym:
                    sym[d] = sym[reg(p[1])]; const.pop(d, None); handled = True
                elif reg(p[1]) in const:
                    const[d] = const[reg(p[1])] & W; sym.pop(d, None); handled = True
            elif m == "movk" and d in const:
                sh = int(p[2].split("#")[1], 0) if len(p) > 2 else 0
                const[d] = ((const[d] & ~(0xFFFF << sh)) | (imm(p[1]) << sh)) & W; handled = True
            elif re.match(r"ldu?r(b|h|sw|sb|sh)?$", m) and d and "[" in o and not o.endswith("!") and "], #" not in o:
                sym[d] = (ea, m + " " + o, []); const.pop(d, None); handled = True
            elif m in ("eor", "add", "sub", "orr", "and") and len(p) == 3:
                a, b = reg(p[1]), p[2]
                if a in sym and val(b) is not None:
                    s = sym[a]; sym[d] = (s[0], s[1], s[2] + [(m, val(b) & W, W)]); const.pop(d, None); handled = True
                elif reg(b) in sym and a in const and m in ("eor", "add"):
                    s = sym[reg(b)]; sym[d] = (s[0], s[1], s[2] + [(m, const[a] & W, W)]); const.pop(d, None); handled = True
                elif a in const and val(b) is not None:
                    v = {"eor": const[a] ^ val(b), "add": const[a] + val(b), "sub": const[a] - val(b),
                         "orr": const[a] | val(b), "and": const[a] & val(b)}[m]
                    const[d] = v & W; sym.pop(d, None); handled = True
            elif m == "mvn" and reg(p[1]) in sym:
                s = sym[reg(p[1])]; sym[d] = (s[0], s[1], s[2] + [("mvn", 0, W)]); handled = True
            elif m in ("cmp", "ccmp", "cmn", "subs", "tst") and len(p) >= 2:
                a = reg(p[0]); b = p[1]
                if m == "subs":
                    a = reg(p[1]); b = p[2]
                cands = []
                if a in sym and val(b) is not None:
                    cands = [(sym[a], val(b))]
                elif reg(b) in sym and a in const:
                    cands = [(sym[reg(b)], const[a])]
                for s, c in cands:
                    if m == "cmn":
                        c = -c
                    if m == "tst":
                        continue
                    x = c & W; ok = True
                    for op, k, WW in reversed(s[2]):
                        if op == "eor": x ^= k
                        elif op == "add": x = (x - k) & WW
                        elif op == "sub": x = (x + k) & WW
                        elif op == "mvn": x = (~x) & WW
                        else:
                            ok = False; break
                    out.append((ea, m, s[0], s[1], len(s[2]), c & W, x if ok else None))
                handled = True
        except (ValueError, IndexError, TypeError, AttributeError):
            pass
        if not handled and d and m not in nonkill:
            if not m.startswith(("st", "b.", "c")) or m in ("csel", "cset", "csinc", "cinc", "csinv", "csneg", "cneg", "csetm"):
                const.pop(d, None); sym.pop(d, None)
            if m in ("ldp", "ldnp") and len(p) > 1:
                r2 = reg(p[1]); const.pop(r2, None); sym.pop(r2, None)
        if m in ("b", "ret", "br", "retab", "retaa", "braa", "brab"):
            const.clear(); sym.clear()
        if m in ("bl", "blr"):
            for r in list(const) + list(sym):
                if r and r.isdigit() and int(r) <= 18:
                    const.pop(r, None); sym.pop(r, None)
    return out


def classify_encoded(img, enc):
    """Mach-O / instruction-encoding meaning of decoded compares, per function."""
    rows = collections.defaultdict(list)
    for ea, m, lea, ltxt, n, c, x in enc:
        base = re.search(r"\[(\w+)", ltxt).group(1)
        if base in ("sp", "x29") or x is None:
            continue
        tag = None
        for v in (x, x & 0xFFFFFFFF):
            if v in MACHO or v in INSN:
                tag = MACHO.get(v) or INSN.get(v); break
        if tag is None and x in LC and re.match(r"ldu?r w\d+, \[x\d+\]$", ltxt):
            tag = LC[x]
        if tag:
            rows[img.func_of(ea)].append(dict(ea=ea, cmp=m, load=ltxt, chain=n, raw=x, meaning=tag))
    return rows


# ------------------------------------------------------------------ report
def analyse(img, data, label):
    R = disasm(img, data)
    starts = {f[0] for f in img.funcs}
    cnt, sites, pair, traps = system_pass(img, R)
    lds, probes = exclusive_pass(R)
    consts = const_pass(R)
    enc = encoded_pass(R, starts)
    return dict(label=label, R=R, cnt=cnt, sites=sites, pair=pair, traps=traps, lds=lds, probes=probes,
                consts=consts, enc=enc, encm=classify_encoded(img, enc))


def fname(img, ea):
    f, n = img.func_of(ea)
    return "%s (0x%X)" % (n, f) if f is not None else "no function"


def summary(img, res):
    c = res["cnt"]
    svc_funcs = {img.func_of(a)[0] for a in res["sites"]["svc"]}
    mrs = sorted(res["sites"]["mrs"] + res["sites"]["msr"])
    enc_funcs = {k: v for k, v in res["encm"].items()}
    macho_f = sorted({f for f, rows in enc_funcs.items() if any(r["meaning"] in MACHO.values() or r["meaning"] in LC.values()
                                                             for r in rows) and not img.library(f[0] or 0, f[1])},
                     key=lambda z: z[0] or 0)
    opb = collections.defaultdict(set)
    for ea, m, lea, ltxt, n, cc, x in res["enc"]:
        if x is not None and re.match(r"ldu?rb ", ltxt) and not re.search(r"\[(sp|x29)", ltxt):
            f = img.func_of(ea)
            if f[0] is not None and not img.library(ea, f[1]) and (x & 0xFF) in OPBYTES:
                opb[f].add(x & 0xFF)
    insn_f = sorted({f for f, rows in enc_funcs.items() if any(r["meaning"] in INSN.values() for r in rows)} |
                    {img.func_of(ea) for ea, n, v in res["consts"] if v in INSN and not img.library(ea, img.func_of(ea)[1])} |
                    {f for f, v in opb.items() if len(v) >= 3},
                    key=lambda z: z[0] or 0)
    return {
        "mrs_msr_sites": len(mrs), "mrs_msr": [fname(img, a) for a in mrs],
        "sysreg_functions": len({img.func_of(a)[0] for a in mrs + res["sites"]["isb"]}),
        "isb": c["isb"], "svc": c["svc"], "svc_functions": len(svc_funcs),
        "hvc_smc": c["hvc"] + c["smc"], "mach_traps": len(res["traps"]),
        "ldaxr_ldxr": len(res["lds"]), "exclusive_probes": [fname(img, a) for a in res["probes"]],
        "brk": c["brk"], "udf": c["udf"], "hlt": c["hlt"], "clrex": c["clrex"],
        "brk_after": dict(res["pair"].most_common()),
        "macho_const_immediates": sum(1 for ea, n, v in res["consts"] if v in MACHO),
        "hash_constants": sorted({"%s: %s" % (n, fname(img, ea)) for ea, n, v in res["consts"] if v in HASH or v in HASH64}),
        "encoded_compares": len(res["enc"]),
        "macho_compare_functions": ["%s (0x%X)" % (f[1], f[0]) for f in macho_f],
        "insn_compare_functions": ["%s (0x%X)" % (f[1], f[0]) for f in insn_f if f[0] is not None],
        "insn_compare_count": len([f for f in insn_f if f[0] is not None]),
        "svc_function_list": sorted("%s (0x%X)" % (img.func_of(a)[1], img.func_of(a)[0]) for a in res["sites"]["svc"]
                                    if img.func_of(a)[0] is not None),
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--bin", default=dpenv.BIN)
    ap.add_argument("--funcs", help="function list from funcs.py (default: built on the fly)")
    ap.add_argument("--ida", help="IDA export directory for the function list (see funcs.py)")
    ap.add_argument("--out", default=dpenv.work("audit", "patterns"))
    a = ap.parse_args()
    if a.funcs:
        fl = json.load(open(a.funcs)); src = a.funcs
    else:
        fl, src = funclist.load(a.bin, a.ida)
    img = Image(a.bin, fl)
    runs = [analyse(img, img.orig, "original")]
    p = img.patched()
    if p is not None:
        runs.append(analyse(img, p, "patched"))
    sums = {r["label"]: summary(img, r) for r in runs}
    os.makedirs(a.out, exist_ok=True)
    json.dump(sums, open(os.path.join(a.out, "patterns.json"), "w"), indent=1)
    keys = [("MRS / MSR sites", "mrs_msr_sites"), ("ISB", "isb"), ("SVC", "svc"), ("functions with SVC", "svc_functions"),
            ("HVC / SMC", "hvc_smc"), ("Mach traps (negative x16)", "mach_traps"), ("LDAXR / LDXR", "ldaxr_ldxr"),
            ("BRK", "brk"), ("UDF", "udf"), ("HLT", "hlt"), ("CLREX", "clrex"),
            ("Mach-O / code-signature immediates", "macho_const_immediates"), ("decoded compares", "encoded_compares"),
            ("functions with MRS / MSR / ISB", "sysreg_functions"), ("instruction-encoding compare functions", "insn_compare_count")]
    L = ["# Pattern scan", "", "Function list: %s (%d functions). Library ranges: data/audit/library_ranges.json." % (src, len(fl)), "",
         "| Pattern | " + " | ".join(r["label"] for r in runs) + " |", "|---|" + "---|" * len(runs)]
    for t, k in keys:
        L.append("| %s | %s |" % (t, " | ".join(str(sums[r["label"]][k]) for r in runs)))
    L.append("| exclusive-monitor probes | %s |" % " | ".join(str(len(sums[r["label"]]["exclusive_probes"])) for r in runs))
    s = sums[runs[-1]["label"]]
    L += ["", "Details (%s):" % runs[-1]["label"], ""]
    for t, k in (("MRS / MSR", "mrs_msr"), ("exclusive-monitor probes", "exclusive_probes"), ("SVC sites", "svc_function_list"),
                 ("hash constants", "hash_constants"), ("Mach-O compares outside library code", "macho_compare_functions"),
                 ("instruction-encoding compares outside library code", "insn_compare_functions")):
        items = s[k]
        if k == "svc_function_list":
            items = ["%s x%d" % (n, c) for n, c in sorted(collections.Counter(items).items())]
        L.append("* %s: %s" % (t, "; ".join(items) if items else "none"))
    L.append("* BRK #1 preceded by: %s" % ", ".join("%s %d" % kv for kv in s["brk_after"].items()))
    same = all(all(sums[r["label"]][k] == sums[runs[0]["label"]][k] for r in runs) for _, k in keys if k not in ("encoded_compares", "insn_compare_count"))
    L += ["", "Counts identical on original and patched bytes: %s" % ("yes" if same else "NO")]
    txt = "\n".join(L) + "\n"
    open(os.path.join(a.out, "patterns.md"), "w").write(txt)
    print(txt)


if __name__ == "__main__":
    main()
