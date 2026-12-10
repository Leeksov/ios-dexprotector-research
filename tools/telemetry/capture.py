#!/usr/bin/env python3
"""Capture telemetry artifacts from the real ios_runtime on the Chomper bench.

python3 tools/telemetry/capture.py --scenario jb_var_jb --out data/telemetry/jb_var_jb
python3 tools/telemetry/capture.py --scenario jb_var_jb --status 500,200 --dpat --out /tmp/x
python3 tools/telemetry/capture.py --scenario clean --link-user user-1234 --out /tmp/y
python3 tools/telemetry/capture.py --scenario netA_nosct --ticks 0,0 --out /tmp/z

What it does on top of tools/bench/bench.py:
  * the report sinks (0x195200 / 0x193E90) run for real instead of being stubbed;
  * the app container is made writable for the emulated process, so the queue files are written;
  * every nanopb encode (0x156D5C) and every rasp_evt_seal (0x1475B0) is dumped, together with the
    X25519 scalar and the HKDF input of the ECIES step, so the sealed blob can be opened offline;
  * after the monitor ticks the upload worker (telem_upload_flush, 0x15FEE4) is called once per
    entry of --status. No socket is opened: mbedtls_net_connect, the handshake, the server
    certificate check and close_notify are stubbed, telem_ssl_write_all (0x16D190) records the
    plaintext HTTP request and mbedtls_ssl_read (0x11F5A4) returns a canned "HTTP/1.1 <status>".
"""
import sys, os, json, shutil, argparse
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "bench")); sys.path.insert(0, os.path.dirname(HERE))
import bench as BM
from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_LR

SINK_ENFORCE, SINK_OBSERVE = 0x195200, 0x193E90
PB_ENCODE_TO_BUFFER = 0x156D5C
EVT_SEAL, ECP_MUL, HKDF = 0x1475B0, 0x123CBC, 0x12B274
UPLOAD_THREAD, UPLOAD_FLUSH = 0x15FB60, 0x15FEE4
SSL_WRITE_ALL, SSL_READ = 0x16D190, 0x11F5A4
NET_STUBS = {0x12BA30: ("mbedtls_net_connect", 0), 0x16CC98: ("net_set_timeouts", 0), 0x112EA0: ("mbedtls_ssl_handshake", 0),
             0x112D88: ("mbedtls_ssl_get_peer_cert", 0x1000), 0x17440C: ("telem_verify_server_cert", 1),
             0x11FA90: ("mbedtls_ssl_close_notify", 0)}
LINK_USER = 0x143984
DESC_NAMES = {0x1B9950: "incident", 0x1B9978: "uploader_state", 0x1B97D8: "tag", 0x1B99A0: "queue_record"}


class Capture(BM.Bench):
    def __init__(self, scenario, out):
        self.out = out
        self.n = 0
        self.threads = []
        self.http = []
        self.resp = b""
        self.status = 200
        self.records = []
        super().__init__(scenario, False)
        from chomper.os.posix import FileProperty
        for p in (self.home, self.home[len("/private"):]):
            self.emu.os.add_file_property(FileProperty(path=p, is_dir=True, readable=True, writeable=True, executable=True))

    def save(self, name, data):
        self.n += 1
        p = os.path.join(self.out, "%03d_%s" % (self.n, name))
        open(p, "wb").write(data)
        return os.path.basename(p)

    def rec(self, kind, **kw):
        kw = {"kind": kind, "phase": self.phase, **kw}
        self.records.append(kw)
        print("  [%s] %s %s" % (self.phase, kind, " ".join("%s=%s" % (k, v) for k, v in kw.items() if k not in ("kind", "phase"))))

    def _setup_instrumentation(self):
        emu, B = self.emu, self.B
        orig = emu.add_interceptor
        emu.add_interceptor = lambda t, cb, ud=None: 0 if t in (B + SINK_ENFORCE, B + SINK_OBSERVE) else orig(t, cb, ud)
        super()._setup_instrumentation()
        emu.add_interceptor = orig
        arg = emu.get_arg

        def enc_ret(ctx):
            if emu.uc.reg_read(UC_ARM64_REG_X0) & 0xFF:
                d = emu.read_bytes(emu.read_u64(ctx[2]), emu.read_u64(ctx[3]))
                nm = DESC_NAMES.get(ctx[0] - B, "pb_%x" % (ctx[0] - B))
                if nm != "tag":
                    self.rec("pb_encode", message=nm, size=len(d), file=self.save(nm + ".pb", d))
        self.hook_ret(B + PB_ENCODE_TO_BUFFER, lambda: [arg(i) for i in range(4)], enc_ret)

        self.seal_keys = {}
        def mul(uc, a, s, u):
            mpi = emu.read_bytes(arg(2), 16)
            self.seal_keys["eph_private_le"] = emu.read_bytes(int.from_bytes(mpi[:8], "little"), 32).hex()
        emu.add_hook(B + ECP_MUL, mul)
        def hk_ret(ctx):
            if ctx[4] == 32 and self.phase not in ("bootstrap0", "bootstrap1", "bootstrap2"):
                self.seal_keys["shared"] = emu.read_bytes(ctx[3], 32).hex()
                self.seal_keys["okm"] = emu.read_bytes(ctx[7], 32).hex()
        self.hook_ret(B + HKDF, lambda: [arg(i) for i in range(8)], hk_ret)
        def seal_ent():
            x = [arg(i) for i in range(4)]
            self.seal_keys = {}
            return {"x": x, "in": emu.read_bytes(x[0], x[1]) if x[0] and x[1] else b""}
        def seal_ret(ctx):
            x = ctx["x"]; out = emu.read_bytes(x[2], x[3])
            fin = self.save("seal_in.bin", ctx["in"]); fout = self.save("seal_out.bin", out)
            meta = {"plaintext": fin, "sealed": fout, "capacity": x[3], **self.seal_keys}
            fj = self.save("seal_keys.json", json.dumps(meta, indent=1).encode())
            self.rec("seal", inlen=x[1], cap=x[3], ret=hex(emu.uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF), files=[fin, fout, fj])
        self.hook_ret(B + EVT_SEAL, seal_ent, seal_ret)

        def pc_create(uc, a, s, u):
            self.threads.append((arg(2) - B, arg(3)))
        emu.add_hook("_pthread_create", pc_create)

        def wr(uc, a, s, u):
            d = emu.read_bytes(arg(1), arg(2))
            if d.startswith(b"POST "):
                self.http = [d]
                self.resp = ("HTTP/1.1 %d X\r\nContent-Length: 0\r\n\r\n" % self.status).encode()
            else:
                self.http.append(d)
                self.rec("http_request", status=self.status, size=len(d),
                         file=self.save("request_%d.http" % self.status, b"".join(self.http)))
            return 0
        emu.add_interceptor(B + SSL_WRITE_ALL, wr)
        def rd(uc, a, s, u):
            d = self.resp[:arg(2)]; self.resp = self.resp[len(d):]
            emu.write_bytes(arg(1), d)
            return len(d)
        emu.add_interceptor(B + SSL_READ, rd)

    def stub_transport(self):
        for off, (nm, v) in NET_STUBS.items():
            self.emu.add_interceptor(self.B + off, lambda uc, a, s, u, v=v: v)

    def link_user(self, user):
        with self.emu.memory_scope() as mem:
            self.call("link_user", LINK_USER, 0, 0, mem.create_string(user))

    def upload(self, statuses):
        workers = [a for s, a in self.threads if s == UPLOAD_THREAD]
        for i, st in enumerate(statuses):
            self.status = st
            for w in workers:
                r = self.call("upload%d_%d" % (i, st), UPLOAD_FLUSH, w)
                base, cap = self.emu.read_u64(w + 24), self.emu.read_u64(w + 32)
                self.rec("uploader", flush_ok=r, backoff_base_s=base, backoff_max_s=cap)

    def force_dpat(self):
        for s, a in self.threads:
            if s == UPLOAD_THREAD:
                self.emu.write_u8(a + 184 + 32, 1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", default="jb_var_jb")
    ap.add_argument("--out", required=True)
    ap.add_argument("--ticks", default="2,3", help="slow,fast monitor ticks")
    ap.add_argument("--status", default="200", help="HTTP status per upload round, e.g. 500,200")
    ap.add_argument("--dpat", action="store_true", help="force the dpat.* diagnostic tags (disabled in this build)")
    ap.add_argument("--link-user", help="call RtcStatus linkUser: with this id before uploading")
    a = ap.parse_args()
    if os.path.isdir(a.out): shutil.rmtree(a.out)
    os.makedirs(a.out)
    c = Capture(a.scenario, a.out)
    c.boot()
    slow, fast = (int(x) for x in a.ticks.split(","))
    c.ticks(slow, fast)
    c.phase = "capture"
    if a.link_user: c.link_user(a.link_user)
    c.stub_transport()
    if a.dpat: c.force_dpat()
    c.upload([int(x) for x in a.status.split(",")])
    lib = os.path.join(c.fake_home, "Library")
    shutil.copytree(lib, os.path.join(a.out, "Library"), ignore=shutil.ignore_patterns("Caches", "Preferences"))
    json.dump({"scenario": a.scenario, "records": c.records}, open(os.path.join(a.out, "capture.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
