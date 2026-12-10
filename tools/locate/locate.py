#!/usr/bin/env python3
"""Locate every build-specific address and constant in an ios_runtime build.

Usage: locate.py <ios_runtime> [-o build.json] [--no-emu] [--ref data/build/<id>.sigs.json] [--base 0x...]

Nothing below depends on absolute addresses of a particular build. Each value
is derived from one of these anchors, and the method is written to the
"evidence" map of the output:

  * Mach-O structure: segments and sections (looked up by the protector's
    name hash), dyld rebase and bind opcodes, __interpose, __mod_init_func,
    __stubs, and the virtual section table at the start of __DATA0,__content0.
  * Data flow recovered by a64.Scan: ADRP+ADD / ADRP+LDR targets and the
    values of x0..x2 at each BL.
  * Cryptographic verification: a candidate salt, info byte, key or white-box
    input is accepted only when it authenticates a GCM tag, decrypts names to
    NUL-terminated identifiers, makes the config TLV parse exactly, or
    reproduces an entry of the bundle HMAC table.
  * Emulation of the bootstrap at a non-zero slide (optional): confirms the
    section decryptor, the HKDF routine, the white-box table pointer and the
    runtime GOT map.
  * Function fingerprints (sigs.py): named functions and globals of a
    reference build are matched by decrypted strings, imports, selectors,
    syscall count and call-graph neighbours.
"""
import argparse, collections, json, os, struct, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from macho import MachO                      # noqa: E402
from a64 import Scan                         # noqa: E402
import dpcrypto as C                         # noqa: E402

FORMAT = 1


def H(v):
    return None if v is None else "%#x" % v


class Locator:
    def __init__(self, path, emulate=True, base=0x100000000, log=print):
        self.path = path
        self.m = MachO(open(path, "rb").read())
        self.emulate, self.base, self.log = emulate, base, log
        self.sym, self.data, self.val, self.ev = {}, {}, {}, {}
        self.blobs = {}

    # ------------------------------------------------------------ helpers
    def note(self, key, how):
        self.ev[key] = how

    def in_sect(self, a, seg, sect):
        if a is None or not self.m.has_section(seg, sect):
            return False
        lo, n = self.m.section(seg, sect)
        return lo <= a < lo + n

    def in_data_seg(self, a):
        return a is not None and self.m.segment_of(a) == "__DATA"

    def callers(self, f):
        return sorted(set(c[1] for c in self.s.calls_to(f)))

    # ------------------------------------------------------------ 1. structure
    def structure(self):
        m = self.m
        self.s = s = Scan(m)
        self.text = m.section("__TEXT", "__text")
        self.vt_addr, self.nonce8, self.vs = m.vtable()
        self.val["functions_found"] = len(s.starts)
        self.init_funcs = m.pointer_list("__DATA", "__mod_init_func")
        for i, f in enumerate(self.init_funcs):
            self.sym["InitFunc_%d" % i] = f
        self.note("InitFunc_N", "__DATA,__mod_init_func pointers")
        self.interpose = {}
        for rep, slot, name in m.interpose():
            self.interpose[(name or "?").lstrip("_")] = rep
            self.sym["hook_" + (name or "?").lstrip("_")] = rep
        self.note("hook_*", "__DATA,__interpose replacement, original slot bound by dyld to the named symbol")
        self.bound = {a: n.lstrip("_") for a, n in m.binds().items()}
        self.stubs = m.stubs()
        self.data["vtable"] = self.vt_addr
        self.note("vtable", "start of __DATA0,__content0 (name hash h*31+c); nonce8 at +4")

    # ------------------------------------------------------------ 2. bootstrap anchors
    def bootstrap(self):
        s, m = self.s, self.m
        hm = self.interpose.get("malloc")
        if hm is None:
            raise RuntimeError("no malloc interpose")
        own = [t for e, f, t, a in s.calls if f == hm and s.in_text(t)]
        cnt = collections.Counter(own)
        if len(cnt) != 1:
            raise RuntimeError("hook_malloc calls %d internal functions" % len(cnt))
        self.boot = cnt.most_common(1)[0][0]
        self.sym["dp_bootstrap_lazy_init"] = self.boot
        self.note("dp_bootstrap_lazy_init", "only internal BL target of the malloc interpose replacement")
        flags = [r[2] for r in s.refs_in(hm) if r[5] == "mem" and r[3] == 1 and not r[4] and self.in_data_seg(r[2])]
        if len(set(flags)) == 1:
            self.data["g_bootstrap_done"] = flags[0]
            self.note("g_bootstrap_done", "byte global tested by the malloc interpose replacement")
        probes = [p for p in s.excl if p[2] == self.boot] or s.excl
        if len(probes) != 1:
            raise RuntimeError("exclusive-monitor probe: %d candidates" % len(probes))
        self.sym["excl_monitor_probe"] = probes[0][0]
        self.val["excl_status_reg"] = probes[0][1]
        self.note("excl_monitor_probe", "LDAXR; STR; STLXR on one base register inside the bootstrap; "
                                        "address of the instruction after STLXR, value = STLXR status register")

    # ------------------------------------------------------------ 3. level-1 crypto
    def level1(self):
        s, m = self.s, self.m
        text = m.read(*self.text)
        c10 = m.read(self.vs["__content10"][1], self.vs["__content10"][2])
        c9 = m.read(self.vs["__content9"][1], self.vs["__content9"][2])
        cand = collections.Counter()
        for e, f, t, a in s.calls:
            if a[1] is not None and self.in_sect(a[1], "__DATA", "__data"):
                cand[(a[1], t)] += 3 if f == self.boot else 1
        tried = set()
        for (salt, fn), _ in cand.most_common():
            if salt in tried:
                continue
            tried.add(salt)
            prk = C.hkdf_prk(m.read(salt, 32), text)
            for info in range(256):
                k = C.hkdf_expand(prk, bytes([info]))
                p = C.gcm_try(k, c10)
                if p is not None:
                    self.data["hkdf_salt"] = salt
                    self.val["info_content10"] = info
                    self.c10 = p
                    self.prk = prk
                    break
            if "hkdf_salt" in self.data:
                break
        if "hkdf_salt" not in self.data:
            raise RuntimeError("no salt candidate authenticates __content10")
        self.note("hkdf_salt", "x1 of a BL into __DATA,__data; HKDF(salt, __text) key authenticates the __content10 GCM tag")
        for info in range(256):
            p = C.gcm_try(C.hkdf_expand(self.prk, bytes([info])), c9)
            if p is not None:
                self.val["info_content9"] = info
                self.c9 = p
                break
        self.val["wb_tables_size"] = len(self.c9)
        self.note("info_content10/9", "info byte that authenticates the GCM tag of the section")
        salt = self.data["hkdf_salt"]
        fns = collections.Counter(t for e, f, t, a in s.calls if a[1] == salt)
        self.sym["mbedtls_hkdf"] = fns.most_common(1)[0][0]
        self.note("mbedtls_hkdf", "callee that receives the salt in x1")
        self.hkdf_users = sorted(set(f for e, f, t, a in s.calls if a[1] == salt))
        _, _, _, recs = C.import_records(self.c10)
        self.imports = {}
        for got, sym, lib, flag, extra in recs:
            self.imports.setdefault(got, sym[1:] if sym.startswith("_") else sym)
        ga, gs = m.section("__DATA", "__got")
        self.got_map = {a: n for a, n in sorted(self.imports.items()) if ga <= a < ga + gs}
        self.note("got_map", "decrypted __content10 import records inside __DATA,__got (slots bound at runtime)")

    # ------------------------------------------------------------ 4. strings (static part)
    def string_sites(self):
        s = self.s
        _, pa, pn = self.vs["__content2"]
        by = collections.Counter(t for e, f, t, a in s.calls if a[0] is not None and pa <= a[0] < pa + pn)
        dec, n = by.most_common(1)[0]
        self.sym["dp_string_decrypt"] = dec
        self.note("dp_string_decrypt", "function called most often with x0 inside the __content2 pool (%d sites)" % n)
        keyt = [r[2] for r in s.refs_in(dec) if r[5] == "adr" and pa <= r[2] < pa + pn]
        if len(set(keyt)) != 1:
            raise RuntimeError("string key table: %d candidates" % len(set(keyt)))
        self.data["string_keytab"] = keyt[0]
        self.note("string_keytab", "only pool address taken inside dp_string_decrypt")
        self.sites = [(e, f, a[0]) for e, f, t, a in s.calls if t == dec]

    # ------------------------------------------------------------ 5. white-box
    def whitebox(self):
        from uemu import WhiteBox
        from unicorn import UcError
        s, m = self.s, self.m
        salt = self.data["hkdf_salt"]
        use = collections.defaultdict(list)
        for e, f, t, a in s.calls:
            if a[1] is not None and a[1] != salt and self.in_sect(a[1], "__DATA", "__data"):
                use[t].append((e, f, a[1]))
        imports = dict(self.imports)
        imports.update(self.bound)
        _, a7, n7 = self.vs["__content7"]
        strs7 = C.hex_strings(m.read(a7, n7))

        def objc_ok(key):
            good = 0
            for idx, off, h in strs7[:8]:
                pt = C.objc_name(key, self.nonce8, 7, idx, h)
                if pt and pt.endswith(b"\0") and b"\0" not in pt[:-1] and all(32 < c < 127 for c in pt[:-1]):
                    good += 1
            return good == min(8, len(strs7))

        found = None
        for wb1, sites in sorted(use.items(), key=lambda kv: -len(kv[1])):
            tps = set(r[2] for r in s.refs_in(wb1) if r[5] == "mem" and r[3] == 8 and not r[4] and self.in_data_seg(r[2]))
            for tp in sorted(tps):
                try:
                    wb = WhiteBox(m, self.c9, wb1, tp, imports=imports, base=self.base)
                except Exception:
                    continue
                for blob in sorted(set(b for _, _, b in sites)):
                    try:
                        k = wb.dec_va(blob, 16)
                    except UcError:
                        break
                    if objc_ok(k):
                        found = (wb1, tp, wb, blob, k)
                        break
                if found:
                    break
            if found:
                break
        if not found:
            raise RuntimeError("white-box AES not identified")
        wb1, tp, wb, blob, k = found
        self.wb = wb
        self.sym["wb_aes_cbc_decrypt"] = wb1
        self.data["wb_table_ptr"] = tp
        self.blobs["objc_names"] = (blob, 16)
        self.keys = {"objc_names": k}
        self.note("wb_aes_cbc_decrypt", "BL target with __DATA,__data inputs in x1 that loads a table pointer; "
                                        "verified: output decrypts __content7 hex names to identifiers")
        self.note("wb_table_ptr", "qword global loaded by the white-box routine (set to the decrypted __content9)")
        inputs = sorted(set(b for _, _, b in use[wb1]))
        # config key: 32-byte input whose output decrypts __content11 into a TLV that parses exactly
        c11 = self.vs["__content11"][1]
        for b in inputs:
            out = wb.dec_va(b, 32)
            if out[28:32] != b"\0\0\0\0":
                continue
            p = C.config_decrypt(m.read, c11, out)
            if C.tlv_records(p):
                self.blobs["config"] = (b, 32)
                self.keys["config"] = out
                self.config = p
                break
        self.note("blob config", "32-byte white-box input; output = AES-CTR key|counter that makes __content11 parse as TLV")
        # string pool key: 16-byte input whose CTR stream turns __content1 into a pool that decrypts the string sites
        _, a1, n1 = self.vs["__content1"]
        _, pa, pn = self.vs["__content2"]
        best = (0, None)
        for b in inputs:
            if b in (self.blobs["objc_names"][0], self.blobs.get("config", (None,))[0]):
                continue
            key = wb.dec_va(b, 16)
            pool = C.ctr(key, self.nonce8, 1).update(m.read(a1, n1))
            score = 0
            for e, f, va in self.sites[:40]:
                if va is not None and pa <= va < pa + pn:
                    t = C.pool_string(pool, pa, self.data["string_keytab"], va)
                    score += bool(t) and all(9 <= c < 127 for c in t)
            if score > best[0]:
                best = (score, b, key, pool)
        if best[0] < 10:
            raise RuntimeError("string pool key not identified")
        self.blobs["string_pool"] = (best[1], 16)
        self.keys["string_pool"] = best[2]
        self.pool = best[3]
        self.note("blob string_pool", "16-byte white-box input; CTR(tag 1) over __content1 gives a pool in which "
                                      "the string call sites decrypt to printable text")
        # Dart snapshot key: white-box input used by a function whose address a constructor takes
        taken = set(r[2] for f in self.init_funcs for r in s.refs_in(f) if r[5] == "adr" and s.in_text(r[2]))
        for e, f, b in use[wb1]:
            if f in taken and b not in [v[0] for v in self.blobs.values()]:
                self.blobs["dart_snapshot"] = (b, 16)
                self.sym["dp_flutter_snapshot_key"] = f
                self.note("blob dart_snapshot", "white-box input in a function whose address a constructor takes")
                break
        known = set(v[0] for v in self.blobs.values())
        self.wb_other = {b: f for e, f, b in use[wb1] if b not in known}
        # WB-2 (RFC 5649 unwrap): largest function, called with a __data blob in x0
        size = lambda f: s.func_end(f) - f
        cands = [(size(t), t, a[0], e) for e, f, t, a in s.calls
                 if t != wb1 and a[0] is not None and self.in_sect(a[0], "__DATA", "__data")]
        if cands:
            sz, wb2, jwe, site = max(cands)
            if sz >= size(wb1):
                self.sym["wb_aes_kwp_unwrap"] = wb2
                self.sym["rasp_jwe_build"] = s.func_of(site)
                refs = sorted(set(r[2] for r in s.refs if self.in_sect(r[2], "__DATA", "__data")))
                nxt = [r for r in refs if r > jwe]
                self.blobs["jwe"] = (jwe, (nxt[0] - jwe) if nxt else 0x50)
                self.note("wb_aes_kwp_unwrap", "largest function, at least as large as WB-1, called with a __data blob in x0")
                self.note("blob jwe", "x0 of that call; length = distance to the next referenced __data item")
        getters = [f for f in set(r[1] for r in s.refs_to(tp, tp + 8)) if f != wb1]
        for f in getters:
            st = [r for r in s.refs_in(f) if r[2] == tp and r[4]]
            self.sym["wb_set_tables" if st else "wb_get_tables"] = f

    # ------------------------------------------------------------ 6. names and strings
    def decrypt_names(self):
        m = self.m
        self.objc = {}
        self.objc_va = {}
        for sect, tag in (("__content7", 7), ("__content8", 8)):
            _, a, n = self.vs[sect]
            for idx, off, h in C.hex_strings(m.read(a, n)):
                pt = C.objc_name(self.keys["objc_names"], self.nonce8, tag, idx, h)
                if pt is not None:
                    nm = pt.rstrip(b"\0").decode("latin1")
                    self.objc[h.decode()] = nm
                    self.objc_va[a + off] = nm
        _, pa, pn = self.vs["__content2"]
        self.strings = {}
        for e, f, va in self.sites:
            if va is not None and pa <= va < pa + pn:
                self.strings[e] = C.pool_string(self.pool, pa, self.data["string_keytab"], va)
        for t in self.strings.values():
            if t.startswith(b'"iss":"com.licel.dexprotector:'):
                self.val["protector_build"] = t.split(b":")[-1].rstrip(b'"').decode()

    def objc_methods(self):
        """Name ObjC method IMPs from the class and category metadata (names decrypted from __content7/8)."""
        m = self.m
        r = m.rebased_targets()
        name = lambda p: self.objc_va.get(r.get(p))

        def methods(lst, prefix, cls):
            if not lst:
                return
            ent, cnt = m.u32(lst) & 0xFFFC, m.u32(lst + 4)
            if m.u32(lst) & 0x80000000 or ent != 24:
                return                                  # relative method lists are not used by this protector
            for i in range(cnt):
                e = lst + 8 + 24 * i
                sel, imp = name(e), r.get(e + 16)
                if sel and imp and self.s.in_text(imp):
                    self.sym.setdefault("%s[%s %s]" % (prefix, cls, sel), imp)

        def ro_of(c):
            return (r.get(c + 32) or m.u64(c + 32)) & ~7
        n = 0
        for c in (r.get(a) for a in self._ptr_slots("__objc_classlist")):
            if not c:
                continue
            ro = ro_of(c)
            cls = name(ro + 0x18)
            if not cls:
                continue
            methods(r.get(ro + 0x20), "-", cls)
            meta = r.get(c)
            if meta:
                methods(r.get(ro_of(meta) + 0x20), "+", cls)
            n += 1
        for cat in (r.get(a) for a in self._ptr_slots("__objc_catlist")):
            if not cat:
                continue
            cname = name(cat)
            base = r.get(cat + 8)
            cls = name(ro_of(base) + 0x18) if base else None
            if cls is None:
                cls = self.imports.get(cat + 8, "?").replace("OBJC_CLASS_$_", "")
            label = "%s(%s)" % (cls, cname)
            methods(r.get(cat + 16), "-", label)
            methods(r.get(cat + 24), "+", label)
        self.val["objc_classes"] = n
        self.note("-[Class sel]", "__objc_classlist / __objc_catlist method lists, names decrypted from __content7/8")

    def _ptr_slots(self, sect):
        if not self.m.has_section("__DATA", sect):
            return []
        a, n = self.m.section("__DATA", sect)
        return list(range(a, a + n, 8))

    # ------------------------------------------------------------ 7. config, bundle HMAC info byte
    def config_and_hmac(self):
        s, m = self.s, self.m
        cb = self.blobs.get("config", (None,))[0]
        users = sorted(set(r[1] for r in s.refs_to(cb))) if cb else []
        if len(users) == 1:
            self.sym["dp_load_runtime_config"] = users[0]
            for e, f, t, a in s.calls:
                if f == users[0] and a[2] is not None and self.in_data_seg(a[2]):
                    self.sym["dp_parse_config_tlv"] = t
                    self.data["g_runtime_config"] = a[2]
                    break
            self.note("dp_parse_config_tlv", "callee of the config loader (sole user of the config white-box input) "
                                             "that receives a __DATA address in x2 (= g_runtime_config)")
        tags = dict(C.tlv_records(self.config) or [])
        blob = tags.get(0x23, b"")
        table = {blob[i:i + 32] for i in range(0, len(blob) & ~31, 32)}
        text = m.read(*self.text)
        import hmac, hashlib
        for info in range(256):
            k = C.hkdf_expand(self.prk, bytes([info]))
            if hmac.new(k, text, hashlib.sha256).digest() in table:
                self.val["info_bundle_hmac"] = info
                self.note("info_bundle_hmac", "info byte whose HMAC key reproduces the own-__text entry of config tag 0x23")
                break
        users = [f for f in self.hkdf_users if f not in (self.boot,)]
        self.hkdf_callers = users

    # ------------------------------------------------------------ 8. emulation
    def emulation(self):
        from bootemu import Boot
        b = Boot(self.m, self.base, self.sym["dp_bootstrap_lazy_init"], self.sym["excl_monitor_probe"],
                 self.val["excl_status_reg"], self.s.starts, self.data.get("g_bootstrap_done"))
        b.run()
        self.boot_emu = b
        c10 = self.vs["__content10"][1]
        hits = [f for f, args in b.entries.items() if any(a[1] == c10 + 4 and a[2] == c10 + 16 for a in args)]
        direct = [f for f in hits if f in self.s.callees(self.boot)]
        if len(direct) == 1:
            self.sym["dp_decrypt_section"] = direct[0]
            inner = [f for f in hits if f != direct[0] and f in self.s.callees(direct[0])]
            if len(inner) == 1:
                self.sym["mbedtls_gcm_auth_decrypt"] = inner[0]
            self.note("dp_decrypt_section", "emulated bootstrap: callee of the bootstrap entered with "
                                            "x1 = __content10 + 4 (IV), x2 = __content10 + 16 (ciphertext)")
        salt, ta = self.data["hkdf_salt"], self.text[0]
        hk = [f for f, args in b.entries.items() if any(a[1] == salt and a[3] == ta for a in args)]
        if hk and hk[0] != self.sym.get("mbedtls_hkdf"):
            self.log("warning: emulated HKDF %#x differs from static %#x" % (hk[0], self.sym["mbedtls_hkdf"]))
        tp = b.find_pointer_to(self.c9[:64])
        if tp is not None and tp != self.data["wb_table_ptr"]:
            self.log("warning: emulated table pointer %#x differs from static %#x" % (tp, self.data["wb_table_ptr"]))
        self.emu_got = b.got_map()
        diff = {a: (n, self.emu_got.get(a)) for a, n in self.got_map.items() if self.emu_got.get(a) != n}
        self.val["emu_got_mismatch"] = len(diff)
        self.note("emu_got_mismatch", "GOT slots whose runtime binding differs from the static import table")

    # ------------------------------------------------------------ 9. fingerprints
    def match(self, ref):
        import sigs
        feats = sigs.features(self)
        found, gl, stats = sigs.match(feats, self, json.load(open(ref)))
        self.sig_names = {a: n for n, a in found.items()}
        for n, a in found.items():
            self.sym.setdefault(n, a)
        for n, a in gl.items():
            self.data.setdefault(n, a)
        self.val["sig_functions_matched"], self.val["sig_functions_total"] = stats[0], stats[1]
        self.val["sig_globals_matched"], self.val["sig_globals_total"] = stats[2], stats[3]
        self.note("signatures", "named functions/globals of the reference build matched by fingerprint (sigs.py)")

    def apply_names(self, path):
        """Exact names for this very binary (reference build): {"sha256", "functions", "data"}."""
        js = json.load(open(path))
        if js.get("sha256") != self.m.sha256:
            raise RuntimeError("names file %s belongs to another binary" % path)
        self.names_f = {n: int(a, 16) for n, a in js["functions"].items()}
        self.names_d = {n: int(a, 16) for n, a in js["data"].items()}
        self.sig_names = {}
        for n, a in self.names_f.items():
            self.sig_names.setdefault(a, n)
            self.sym.setdefault(n, a)
        for n, a in self.names_d.items():
            self.data.setdefault(n, a)
        for n in ("InitFunc_", "hook_"):
            for k, a in self.sym.items():
                if k.startswith(n):
                    self.sig_names.setdefault(a, k)

    def emit_sigs(self, path):
        import sigs
        names = dict(self.names_f)
        js = sigs.make(self, names, self.names_d)
        struct_names = {}
        for n, a in self.sym.items():
            if sigs.is_structural(n):
                struct_names.setdefault("%#x" % a, []).append(n)
        for k, v in js["functions"].items():
            if k in struct_names:
                v["struct"] = sorted(struct_names[k])
        js["build"] = {"sha256": self.m.sha256, "protector_build": self.val.get("protector_build")}
        open(path, "w").write(json.dumps(js, indent=0, sort_keys=True) + "\n")

    # ------------------------------------------------------------ run / output
    def run(self, ref=None, names=None):
        self.structure()
        self.bootstrap()
        self.level1()
        self.string_sites()
        self.whitebox()
        self.decrypt_names()
        self.objc_methods()
        self.config_and_hmac()
        if self.emulate:
            self.emulation()
        if names:
            self.apply_names(names)
        elif ref and os.path.exists(ref):
            self.match(ref)
        return self

    def to_json(self):
        m = self.m
        fname = getattr(self, "sig_names", None)
        if fname is None:
            fname = {}
            for n, a in self.sym.items():
                fname.setdefault(a, n)

        def fn_name(a):
            return fname.get(a, "sub_%X" % a)

        out = collections.OrderedDict()
        out["format"] = FORMAT
        out["build"] = {"protector_build": self.val.get("protector_build"), "sha256": m.sha256, "uuid": m.uuid,
                        "size": len(m.d), "cryptid": m.cryptid}
        out["sections"] = {k: [H(a), H(n)] for k, (a, n) in m.sections().items()}
        out["segments"] = {n: [H(vm), H(vs), H(fo), H(fs)] for n, vm, vs, fo, fs in m.segs}
        out["vsections"] = {k: [sg, H(a), H(n)] for k, (sg, a, n) in self.vs.items()}
        out["nonce8"] = self.nonce8.hex()
        out["symbols"] = {k: H(v) for k, v in sorted(self.sym.items(), key=lambda kv: kv[1])}
        out["data"] = {k: H(v) for k, v in sorted(self.data.items(), key=lambda kv: kv[1])}
        out["values"] = dict(self.val)
        out["blobs"] = {k: [H(a), n] for k, (a, n) in self.blobs.items()}
        out["wb1_other_inputs"] = {H(b): H(f) for b, f in sorted(self.wb_other.items())}
        out["keys"] = {k: v.hex() for k, v in self.keys.items()}
        out["init_funcs"] = [H(f) for f in self.init_funcs]
        out["interpose"] = {k: H(v) for k, v in self.interpose.items()}
        out["bound"] = {H(a): n for a, n in sorted(self.bound.items())}
        out["got_map"] = {H(a): n for a, n in self.got_map.items()}
        out["imports"] = {H(a): n for a, n in sorted(self.imports.items())}
        out["stubs"] = {H(a): H(g) for a, g in sorted(self.stubs.items())}
        out["string_sites"] = [[H(e), fn_name(f), H(b) if b is not None else "unresolved"] for e, f, b in self.sites]
        out["string_sites_func"] = [H(f) for e, f, b in self.sites]
        out["evidence"] = self.ev
        return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("binary")
    ap.add_argument("-o", "--out")
    ap.add_argument("--no-emu", action="store_true", help="skip the bootstrap emulation stage")
    ap.add_argument("--ref", default=os.path.join(HERE, "..", "..", "data", "build", "20261106-202612031342.sigs.json"),
                    help="reference signatures for named functions and globals")
    ap.add_argument("--names", help="exact names for this binary (only when producing a reference build file)")
    ap.add_argument("--emit-sigs", help="write reference signatures for this binary (requires --names)")
    ap.add_argument("--base", default="0x100000000", help="slide used for every emulation")
    a = ap.parse_args()
    L = Locator(a.binary, emulate=not a.no_emu, base=int(a.base, 16), log=lambda s: print(s, file=sys.stderr))
    L.run(a.ref, a.names)
    if a.emit_sigs:
        L.emit_sigs(a.emit_sigs)
    js = json.dumps(L.to_json(), indent=1)
    if a.out:
        os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
        open(a.out, "w").write(js + "\n")
        v = L.val
        print("%s: protector build %s, %d functions, salt %#x, WB %#x, %d string sites, %s/%s named functions" % (
            a.out, v.get("protector_build"), v["functions_found"], L.data["hkdf_salt"], L.sym["wb_aes_cbc_decrypt"],
            len(L.sites), v.get("sig_functions_matched", "-"), v.get("sig_functions_total", "-")))
    else:
        print(js)


if __name__ == "__main__":
    main()
