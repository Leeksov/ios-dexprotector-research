"""Network-module fakes for the Chomper bench (config injection, threads, DNS, sockets, TLS peer, SecTrust, proxy, ifaddrs)."""
import os, sys, struct
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import dpenv, dpbuild
import make_cfg

BI = dpbuild.for_binary(dpenv.BIN) if os.path.exists(dpenv.BIN) else dpbuild.load()
S = BI.sym
CFG = BI.data("g_runtime_config")


def named(pairs):
    """{image address: label} for the (symbol, label) pairs located in this build."""
    return {S(n): label for n, label in pairs if BI.has_sym(n)}


def inject_cfg(b, blob):
    emu, B = b.emu, b.B
    buf = emu.create_buffer(len(blob) + 16); emu.write_bytes(buf, blob)
    def on_parse(uc, a, s, u):
        n0 = emu.get_arg(1)
        emu.uc.reg_write(b.REG_X0, buf); emu.uc.reg_write(b.REG_X0 + 1, len(blob))
        b.ev("cfg_inject", orig_len=n0, new_len=len(blob)) if not getattr(b, "_cfg_inj", 0) else None
        b._cfg_inj = 1
    emu.add_hook(B + S("dp_parse_config_tlv"), on_parse)


def dump_cfg(b, tag=""):
    emu, B = b.emu, b.B
    c = emu.read_bytes(B + CFG, 200)
    A = {"mode": c[0x28], "probe_all": c[0x29], "min_sct": struct.unpack_from("<Q", c, 0x38)[0],
         "n": struct.unpack_from("<H", c, 0x40)[0], "present": c[0x50]}
    Bp = {"mode": c[0x58], "probe_all": c[0x59], "n": struct.unpack_from("<H", c, 0x64)[0], "present": c[0x70]}
    b.ev("cfg_state", at=tag, policyA=A, policyB=Bp, tag11_write=c[0x21], tag22_send=c[0x7A], tag28=c[0xC0], tag29=c[0xC1], latched=c[0x79])


def place_support(b, data):
    """support.txt (signed CT log list) next to the framework binary: Frameworks/ios_runtime.framework/support.txt"""
    d = os.path.join(b.fake_app, "Frameworks", "ios_runtime.framework"); os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "support.txt"), "wb").write(data)
    open(os.path.join(b.fake_app, "support.txt"), "wb").write(data)
    b.ev("support_txt", bytes=len(data))


def setup(e, a=None, b=None, overrides=None, support=b"not-a-signed-log-list", net=None):
    blob = make_cfg.build(a=a, b=b, overrides=overrides)
    e.net_trace = True
    e.cfg_blob = blob
    def inst(bench):
        from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_LR
        bench.REG_X0 = UC_ARM64_REG_X0; bench.REG_LR = UC_ARM64_REG_LR
        bench.net = FakeNet(bench, net or {}); bench.net.install()
        install_platform(bench, net or {})
        trace_rets(bench, named([("rasp_mbedtls_client", "rasp_mbedtls_client"), ("mbedtls_x509_crt_parse_der", "x509_crt_parse_der"),
                                 ("ct_find_log", "ct_find_log"), ("ct_verify_sct", "ct_verify_sct"),
                                 ("rasp_check_vpn_proxy", "rasp_check_vpn_proxy"), ("rasp_net_report_event", "rasp_net_report_event"),
                                 ("rasp_net_resolve_and_probe_thread", "net_resolve_and_probe"),
                                 ("rasp_net_ssl_pin_evaluate", "rasp_net_ssl_pin_evaluate"), ("rasp_net_pin_report", "rasp_net_pin_report"),
                                 ("rasp_net_report_build_evt20", "net_report_build(evt20)"), ("rasp_telemetry_enabled", "telemetry_enabled?"),
                                 ("rasp_telemetry_enqueue", "telemetry_enqueue"), ("rasp_net_policyA_check_host", "policyA_check"),
                                 ("rasp_net_policyB_check_host", "policyB_check"),
                                 ("rasp_net_policyB_probe_and_report", "policyB_probe_and_report")]))
        def enq(uc, a, s_, u):
            env_ = bench.emu.get_arg(1)
            try: t = struct.unpack("<H", bench.emu.read_bytes(env_ + 0x188, 2))[0]
            except Exception: t = None
            bench.ev("TELEMETRY_EVENT", evt_type=t, phase=bench.phase)
        bench.emu.add_hook(bench.B + S("rasp_telemetry_enqueue"), enq)
        orig_ovr = bench.dlsym_override
        def ovr(n):
            r = orig_ovr(n)
            if bench.phase.startswith("egress") or n.startswith(("Sec", "CFNetwork", "getifaddrs", "SCDynamic", "CNCopy")):
                bench.ev("dlsym_rt", name=n, hooked=r is not None)
            return r
        bench.dlsym_override = ovr
        inject_cfg(bench, blob)
        if support is not None: place_support(bench, support)
        trace_rets(bench, named([("+[ckHZ7l5jOEM6SL3ZAN load]", "+[ckHZ load]"), ("rasp_net_load_support_policy", "net_support_policy_load"),
                                 ("rasp_telemetry_init", "rasp_telemetry_init"), ("dp_rebind_symbols_all_images", "dp_rebind_symbols_all_images"),
                                 ("+[m2ldvCdrE5YiA1RV9aH2LXr load]", "+[m2ldv load]"),
                                 ("+[lR4RIvpUMpy5TaVsbOoglz10xfUpJE load]", "+[lR4R load]")]))
    e.post_instrument.append(inst)
    e.pre_init.append(report_objc_crash)
    e.pre_init.append(lambda bench: dump_cfg(bench, "after +load"))


def trace_rets(bench, fns):
    emu = bench.emu
    from unicorn.arm64_const import UC_ARM64_REG_X0
    for off, nm in fns.items():
        def ent(off=off, nm=nm):
            return {"x": [emu.get_arg(i) for i in range(6)]}
        def ret(ctx, off=off, nm=nm):
            bench.ev("ret", fn=nm, args=[hex(v) for v in ctx["x"]], ret=hex(emu.uc.reg_read(UC_ARM64_REG_X0)))
        bench.hook_ret(bench.B + off, ent, ret)


def report_objc_crash(b):
    c = b.crash_ctx
    if c:
        b.ev("objc_load_crash", pc=b.sym(c["pc"]), lr=b.sym(c["lr"]), x=[hex(v) for v in c["x"][:4]], chain=c["fpchain"])
        b.crash_ctx = None


# ======================================================================== in-process network
import ssl, socket as _pysock, datetime, hashlib, base64

CERTDIR = os.path.join(HERE, "certs")


def gen_pki(host, kind="good", scts=None):
    """Return (chain_pem_path, key_path, leaf_der, ca_der). kind: good | selfsigned. Cached per (host, kind)."""
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa, ec
    os.makedirs(CERTDIR, exist_ok=True)
    tagn = "%s_%s" % (host.replace("*", "w"), kind)
    if scts is not None:
        tagn += "_" + "-".join(x["log"] + ("B" if x.get("bad_sig") else "") + ("F" if x.get("future") else "") for x in scts)
    cp, kp = os.path.join(CERTDIR, tagn + ".chain.pem"), os.path.join(CERTDIR, tagn + ".key.pem")
    meta = os.path.join(CERTDIR, tagn + ".der")
    if os.path.exists(cp) and os.path.exists(meta) and scts is None:
        d = open(meta, "rb").read(); n = struct.unpack("<I", d[:4])[0]
        return cp, kp, d[4:4 + n], d[4 + n:]
    now = datetime.datetime(2025, 1, 1)
    cak = os.path.join(CERTDIR, "ca_%s.key.pem" % kind)
    if not os.path.exists(cak):
        open(cak, "wb").write(ec.generate_private_key(ec.SECP256R1()).private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    cakey = serialization.load_pem_private_key(open(cak, "rb").read(), None)
    caname = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Bench Root CA" if kind == "good" else "Charles Proxy CA")])
    if scts is not None:
        d = os.path.join(CERTDIR, "pid%d" % os.getpid()); os.makedirs(d, exist_ok=True)
        cp, kp, meta = (os.path.join(d, os.path.basename(x)) for x in (cp, kp, meta))
    ca = (x509.CertificateBuilder().subject_name(caname).issuer_name(caname).public_key(cakey.public_key())
          .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), True).sign(cakey, hashes.SHA256()))
    if scts is not None:
        import ctfake
        ca_spki = cakey.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        leaf, key = ctfake.issue(host, cakey, caname, ca_spki, scts, CERTDIR, tagn)
    else:
      key = ec.generate_private_key(ec.SECP256R1())
      leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]))
            .issuer_name(caname).public_key(key.public_key()).serial_number(2)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3000))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), False)
            .sign(cakey, hashes.SHA256()))
    open(cp, "wb").write(leaf.public_bytes(serialization.Encoding.PEM) + ca.public_bytes(serialization.Encoding.PEM))
    open(kp, "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    ld, cd = leaf.public_bytes(serialization.Encoding.DER), ca.public_bytes(serialization.Encoding.DER)
    open(meta, "wb").write(struct.pack("<I", len(ld)) + ld + cd)
    return cp, kp, ld, cd


def spki_pin(der):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    c = x509.load_der_x509_certificate(der)
    spki = c.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(hashlib.sha256(spki).digest()).decode()


def parse_client_hello(d):
    """Cipher suites, SNI and record length of a TLS ClientHello (first client flight)."""
    try:
        if d[0] != 0x16 or d[5] != 1: return None
        i = 5 + 4 + 2 + 32
        i += 1 + d[i]
        n = struct.unpack(">H", d[i:i + 2])[0]; suites = [struct.unpack(">H", d[i + 2 + k:i + 4 + k])[0] for k in range(0, n, 2)]
        i += 2 + n; i += 1 + d[i]
        end = i + 2 + struct.unpack(">H", d[i:i + 2])[0]; i += 2
        sni, exts = None, []
        while i + 4 <= end:
            t, ln = struct.unpack(">HH", d[i:i + 4]); exts.append(t)
            if t == 0: sni = d[i + 9:i + 4 + ln].decode(errors="replace")
            i += 4 + ln
        return {"record_len": len(d), "n_suites": len(suites), "suites": ",".join("%04x" % x for x in suites), "sni": sni, "extensions": exts}
    except Exception:
        return None


class TLSPeer:
    """Server side of one fake TCP connection; optional HTTP CONNECT proxy preamble."""
    def __init__(self, net, host, port, proxy=False):
        self.net, self.host, self.port, self.proxy = net, host, port, proxy
        self.out = bytearray(); self.inbuf = bytearray(); self.tls = None; self.log = []
        self.closed = False
        if not proxy: self._start_tls(host)

    def _start_tls(self, sni_host):
        srv = self.net.servers.get(sni_host) or self.net.servers.get("*")
        if srv is None:
            self.closed = True; return
        cp, kp = srv["chain"], srv["key"]
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cp, kp)
        self.ib, self.ob = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = ctx.wrap_bio(self.ib, self.ob, server_side=True)
        self.hs_done = False

    def client_sent(self, data):
        self.log.append(("c>s", len(data)))
        if self.tls is None and self.proxy:
            self.inbuf += data
            if b"\r\n\r\n" in self.inbuf:
                req = bytes(self.inbuf).split(b"\r\n")[0].decode(errors="replace")
                self.net.b.ev("proxy_request", line=req)
                self.inbuf.clear()
                self.out += b"HTTP/1.1 200 Connection established\r\n\r\n"
                tgt = req.split(" ")[1].split(":")[0] if " " in req else self.host
                self._start_tls(tgt)
            return
        if self.tls is None: return
        if not self.hs_done and not getattr(self, "hello_seen", False):
            self.hello_seen = True
            ch = parse_client_hello(bytes(data))
            if ch: self.net.b.ev("client_hello", host=self.host, **ch)
        self.ib.write(bytes(data))
        self._pump()

    def _pump(self):
        try:
            if not self.hs_done:
                self.tls.do_handshake(); self.hs_done = True
                self.net.b.ev("tls_server", event="handshake_done", host=self.host, cipher=self.tls.cipher()[0], version=self.tls.version())
            else:
                try:
                    d = self.tls.read(65536)
                    if d: self.net.b.ev("tls_server", event="app_data", n=len(d), head=d[:60])
                except ssl.SSLWantReadError: pass
        except ssl.SSLWantReadError:
            pass
        except ssl.SSLError as e:
            self.net.b.ev("tls_server", event="ssl_error", err=str(e)[:160])
        o = self.ob.read()
        if o: self.out += o

    def client_read(self, n):
        d = bytes(self.out[:n]); del self.out[:n]
        self.log.append(("s>c", len(d)))
        return d


class FakeNet:
    def __init__(self, b, spec):
        self.b, self.spec = b, spec
        self.fds = {}; self.next_fd = 900
        self.dns = spec.get("dns", {})           # host -> ip | None (fail)
        self.servers = {}                         # sni -> {chain,key,leaf,ca}
        self.addr2host = {}
        for h, kind in spec.get("servers", {}).items():
            scts = None
            if isinstance(kind, dict): scts = kind.get("scts"); kind = kind.get("kind", "good")
            cp, kp, ld, cd = gen_pki(h if h != "*" else "unknown.example", kind, scts)
            self.servers[h] = {"chain": cp, "key": kp, "leaf": ld, "ca": cd, "kind": kind}
        self.threads = 0

    # ---- libc-level interceptors
    def install(self):
        b, emu = self.b, self.b.emu
        b.intercept("_getaddrinfo", lambda *a: self.getaddrinfo())
        b.intercept("_freeaddrinfo", lambda *a: 0)
        self.sync_threads = {b.B + S("rasp_net_tls_probe_worker"), b.B + S("rasp_net_ssl_pin_evaluate")}
        self.fake_tids = set()
        pc = emu.find_symbol("_pthread_create").address
        pj = emu.find_symbol("_pthread_join").address
        from unicorn.arm64_const import UC_ARM64_REG_PC, UC_ARM64_REG_X0
        def hk_create(uc, a, s, u):
            if emu.get_arg(2) in self.sync_threads:
                self.pthread_create()
                uc.reg_write(UC_ARM64_REG_X0, 0); uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(b.REG_LR))
        def hk_join(uc, a, s, u):
            if emu.get_arg(0) in self.fake_tids:
                uc.reg_write(UC_ARM64_REG_X0, 0); uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(b.REG_LR))
        emu.add_hook(pc, hk_create); emu.add_hook(pj, hk_join)
        uz = emu.find_symbol("_usleep").address
        def hk_usleep(uc, a, s, u):
            if b.B <= uc.reg_read(b.REG_LR) < b.B + BI.image_end and b.phase.startswith("egress"):
                uc.reg_write(UC_ARM64_REG_X0, 0); uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(b.REG_LR))
        emu.add_hook(uz, hk_usleep)
        st = b.sys_table
        for no in (97,): st[no] = self.sys_socket
        for no in (98, 409): st[no] = self.sys_connect
        for no in (3, 396): st[no] = self.sys_read
        for no in (4, 397): st[no] = self.sys_write
        for no in (29, 403): st[no] = self.sys_recvfrom
        for no in (133, 413): st[no] = self.sys_sendto
        for no in (6, 399): st[no] = self.sys_close
        for no in (92, 406): st[no] = self.sys_fcntl
        for no in (105,): st[no] = self.sys_setsockopt
        for no in (118,): st[no] = self.sys_getsockopt
        for no in (31,): st[no] = self.sys_getpeername
        for no in (93, 407): st[no] = self.sys_select
        for no in (230, 417): st[no] = self.sys_poll

    def getaddrinfo(self):
        emu = self.b.emu
        node = emu.read_string(emu.get_arg(0)) if emu.get_arg(0) else None
        serv = emu.read_string(emu.get_arg(1)) if emu.get_arg(1) else "0"
        res = emu.get_arg(3)
        ip = self.dns.get(node, self.dns.get("*"))
        self.b.ev("dns", host=node, port=serv, ip=ip, by=self.b.sym(emu.uc.reg_read(self.b.REG_LR)))
        if ip is None: return 8   # EAI_NONAME
        ips = ip if isinstance(ip, (list, tuple)) else [ip]
        port = int(serv) if serv.isdigit() else 443
        nxt = 0
        for a in reversed(ips):                  # struct addrinfo list, one AF_INET entry per address
            ai = emu.create_buffer(48 + 16); emu.write_bytes(ai, b"\0" * 64)
            sa = ai + 48
            emu.write_bytes(sa, bytes([16, 2]) + struct.pack(">H", port) + _pysock.inet_aton(a) + b"\0" * 8)
            emu.write_bytes(ai, struct.pack("<iiiiI", 0, 2, 1, 6, 16))
            emu.write_u64(ai + 32, sa); emu.write_u64(ai + 40, nxt)
            nxt = ai
            self.addr2host[a] = node
        emu.write_u64(res, nxt)
        return 0

    def pthread_create(self):
        emu, b = self.b.emu, self.b
        pth, fn, arg = emu.get_arg(0), emu.get_arg(2), emu.get_arg(3)
        self.threads += 1
        b.ev("thread", start=b.sym(fn), n=self.threads)
        if pth: emu.write_u64(pth, 0x7000 + self.threads)
        self.fake_tids.add(0x7000 + self.threads)
        try:
            emu.call_address(fn, arg)
        except Exception as ex:
            b.ev("crash", fn="thread " + b.sym(fn), err=repr(ex)[:200])
        return 0

    # ---- syscalls
    def _arg(self, i): return self.b.emu.get_arg(i)

    def sys_socket(self):
        dom, typ, proto = self._arg(0), self._arg(1), self._arg(2)
        if dom not in (2, 30) or not self.spec.get("allow_tcp", True):
            return (1, 0)
        fd = self.next_fd; self.next_fd += 1
        self.fds[fd] = {"peer": None}
        self.b.ev("sock", op="socket", fd=fd, by=self.b.pc_owner()) if self.b.verbose else None
        return (0, fd)

    def sys_connect(self):
        fd, sa = self._arg(0), self._arg(1)
        if fd not in self.fds: return None
        raw = self.b.emu.read_bytes(sa, 16)
        port = struct.unpack(">H", raw[2:4])[0]; ip = _pysock.inet_ntoa(raw[4:8])
        host = self.addr2host.get(ip, ip)
        proxy = self.spec.get("proxy")
        is_proxy = bool(proxy) and (ip == proxy.get("ip") and port == proxy.get("port"))
        self.b.ev("sock", op="connect", fd=fd, ip=ip, port=port, host=host, via_proxy=is_proxy, by=self.b.sym(self.b.emu.uc.reg_read(self.b.REG_LR)))
        if self.spec.get("refuse") or ip in self.spec.get("refuse_ips", ()): return (61, 0)
        self.fds[fd]["peer"] = TLSPeer(self, host, port, proxy=is_proxy)
        return (0, 0)

    def _send(self, fd, buf, n):
        p = self.fds[fd]["peer"]
        if p is None: return (57, 0)
        p.client_sent(self.b.emu.read_bytes(buf, n))
        return (0, n)

    def _recv(self, fd, buf, n):
        p = self.fds[fd]["peer"]
        if p is None: return (57, 0)
        d = p.client_read(n)
        if not d:
            return (0, 0)    # EOF
        self.b.emu.write_bytes(buf, d)
        return (0, len(d))

    def sys_read(self):
        fd = self._arg(0)
        if fd not in self.fds: return None
        return self._recv(fd, self._arg(1), self._arg(2))

    def sys_write(self):
        fd = self._arg(0)
        if fd not in self.fds: return None
        return self._send(fd, self._arg(1), self._arg(2))

    def sys_recvfrom(self):
        fd = self._arg(0)
        if fd not in self.fds: return None
        return self._recv(fd, self._arg(1), self._arg(2))

    def sys_sendto(self):
        fd = self._arg(0)
        if fd not in self.fds: return None
        return self._send(fd, self._arg(1), self._arg(2))

    def sys_close(self):
        fd = self._arg(0)
        if fd not in self.fds: return None
        p = self.fds.pop(fd)["peer"]
        self.b.ev("sock", op="close", fd=fd, log=p.log[:12] if p else None)
        return (0, 0)

    def sys_fcntl(self):
        fd = self._arg(0)
        if fd not in self.fds: return None
        return (0, 2)

    def sys_setsockopt(self):
        return (0, 0) if self._arg(0) in self.fds else None

    def sys_getsockopt(self):
        fd = self._arg(0)
        if fd not in self.fds: return None
        if self._arg(3): self.b.emu.write_u32(self._arg(3), 0)
        return (0, 0)

    def sys_getpeername(self):
        fd, sa, ln = self._arg(0), self._arg(1), self._arg(2)
        if fd not in self.fds: return None
        ip, port = self.fds[fd].get("sa", ("10.0.0.5", 443))
        self.b.emu.write_bytes(sa, bytes([16, 2]) + struct.pack(">H", port) + _pysock.inet_aton(ip) + b"\0" * 8)
        if ln: self.b.emu.write_u32(ln, 16)
        return (0, 0)

    def sys_select(self):
        return (0, 1)

    def sys_poll(self):
        fds, n = self._arg(0), self._arg(1)
        emu = self.b.emu
        for i in range(n):
            ev = emu.read_u16(fds + 8 * i + 4) if hasattr(emu, "read_u16") else struct.unpack("<H", emu.read_bytes(fds + 8 * i + 4, 2))[0]
            emu.write_bytes(fds + 8 * i + 6, struct.pack("<H", ev & 0x5))
        return (0, n)


# NB: tag 0x11 rebinds send() -> rasp_hook_send (original kept in g_orig_send);
#     tag 0x22 rebinds write() -> rasp_hook_write (original in g_orig_write)
ORIG_SLOTS = {"send": BI.data("g_orig_send"), "write": BI.data("g_orig_write"),
              "nw_endpoint_create_host": BI.data("g_orig_nw_endpoint_create_host")}


def egress(b, host, port="443", via="nw"):
    """Drive one hooked egress path and record the verdict."""
    emu, B = b.emu, b.B
    b.phase = "egress:%s:%s" % (via, host)
    slots = {k: emu.read_u64(B + v) for k, v in ORIG_SLOTS.items()}
    b.ev("hook_slots", **{k: b.sym(v) if v else "0" for k, v in slots.items()})
    if via == "nw":
        if not slots["nw_endpoint_create_host"]:
            emu.write_u64(B + ORIG_SLOTS["nw_endpoint_create_host"], b.pyfunc("orig_nw_endpoint_create_host", lambda: (b.ev("orig_called", fn="nw_endpoint_create_host"), b.new_objc("NSObject"))[1]))
        try:
            r = emu.call_address(B + S("rasp_hook_nw_endpoint_create_host"), emu.create_string(host), emu.create_string(port))
            b.ev("EGRESS", via="nw_endpoint_create_host", host=host, port=port, allowed=(r != 0), ret=hex(r))
        except Exception as ex:
            b.ev("crash", fn="egress nw", err=repr(ex)[:300])
    elif via in ("A", "B"):
        out = emu.create_buffer(8); emu.write_u32(out, 0xAAAA)
        fn = S("rasp_net_policyA_check_host") if via == "A" else S("rasp_net_policyB_check_host")
        try:
            emu.call_address(B + fn, emu.create_string(host), emu.create_string(port), out)
            v = emu.read_u32(out)
            b.ev("EGRESS", via="policy" + via, host=host, verdict=v if v < 2**31 else v - 2**32)
        except Exception as ex:
            b.ev("crash", fn="egress " + via, err=repr(ex)[:300])


def inject_ct_loglist(b, names):
    """In-memory replacement for a verified support.txt: parse our DER log list with the module's own parser
    (ct_log_list_parse) and install it as g_ct_log_list (the global CT log list)."""
    import ctfake
    emu, B = b.emu, b.B
    der = ctfake.loglist_der(names)
    buf = emu.create_buffer(len(der) + 16); emu.write_bytes(buf, der)
    lst = emu.call_symbol("_calloc", 1, 0x48)
    r = emu.call_address(B + S("ct_log_list_parse"), lst, buf, len(der))
    if r == 0:
        emu.write_u64(B + BI.data("g_ct_log_list"), lst)
    b.ev("ct_loglist_inject", logs=names, der_len=len(der), parse_ret=hex(r & 0xFFFFFFFF), installed=(r == 0))


# ======================================================================== ObjC helpers / platform fakes
class ObjC:
    def __init__(self, b):
        self.b, self.e = b, b.emu
    def cls(self, n):
        with self.e.memory_scope() as m: return self.e.call_symbol("_objc_getClass", m.create_string(n))
    def sel(self, n):
        with self.e.memory_scope() as m: return self.e.call_symbol("_sel_registerName", m.create_string(n))
    def msg(self, o, s, *a):
        return self.e.call_symbol("_objc_msgSend", o, self.sel(s), *a)
    def nsstr(self, s):
        p = self.e.create_string(s)
        return self.msg(self.cls("NSString"), "stringWithUTF8String:", p)
    def num(self, v):
        return self.msg(self.cls("NSNumber"), "numberWithInt:", v)
    def dict(self, d):
        md = self.msg(self.cls("NSMutableDictionary"), "dictionary")
        for k, v in d.items():
            self.msg(md, "setObject:forKey:", self.conv(v), self.nsstr(k))
        return self.msg(md, "retain")
    def conv(self, v):
        if isinstance(v, bool) or isinstance(v, int): return self.num(int(v))
        if isinstance(v, str): return self.nsstr(v)
        if isinstance(v, dict): return self.dict(v)
        if isinstance(v, list):
            a = self.msg(self.cls("NSMutableArray"), "array")
            for x in v: self.msg(a, "addObject:", self.conv(x))
            return a
        return v


def install_platform(b, spec):
    """SecTrust*, CFNetworkCopySystemProxySettings fakes (dlsym-resolved / imported symbols)."""
    oc = ObjC(b); b.objc = oc
    env = b.env
    st = spec.get("sectrust", True)
    def sec_cert():
        d = b.emu.get_arg(1)
        b.ev("SecCertificateCreateWithData", data=hex(d)) if b.verbose else None
        return oc.msg(d, "retain") if d else 0
    def sec_policy():
        b.ev("SecPolicyCreateSSL", server=b.emu.get_arg(0))
        return b.new_objc("NSObject")
    def sec_trust_create():
        out = b.emu.get_arg(2)
        b.emu.write_u64(out, b.new_objc("NSObject"))
        return 0
    def sec_trust_eval():
        e = b.emu.get_arg(1)
        if e: b.emu.write_u64(e, 0)
        b.ev("SecTrustEvaluateWithError", result=bool(st))
        return 1 if st else 0
    for n, f in (("SecCertificateCreateWithData", sec_cert), ("SecPolicyCreateSSL", sec_policy),
                 ("SecTrustCreateWithCertificates", sec_trust_create), ("SecTrustEvaluateWithError", sec_trust_eval)):
        b.intercept("_" + n, lambda *a, f=f: f())
    prox = spec.get("proxy_settings")
    def cfproxy():
        if prox is None:
            r = oc.dict({"__SCOPED__": {"en0": {"ExceptionsList": ["*.local", "169.254/16"], "FTPPassive": 1}},
                         "ExceptionsList": ["*.local", "169.254/16"], "FTPPassive": 1})
        else:
            r = oc.dict(prox)
        b.ev("CFNetworkCopySystemProxySettings", returned=prox if prox is not None else "stock (en0 only)", by=b.sym(b.emu.uc.reg_read(b.REG_LR)))
        return r
    b.intercept("_CFNetworkCopySystemProxySettings", lambda *a: cfproxy())


def client_hello(host):
    """Real TLS ClientHello bytes with SNI=host (Python ssl client over MemoryBIO)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    ib, ob = ssl.MemoryBIO(), ssl.MemoryBIO()
    c = ctx.wrap_bio(ib, ob, server_hostname=host)
    try: c.do_handshake()
    except ssl.SSLWantReadError: pass
    return ob.read()


def egress_write(b, host, port=443):
    """libc write() on a connected socket carrying a TLS ClientHello -> rasp_hook_send."""
    emu, B, net = b.emu, b.B, b.net
    b.phase = "egress:send:%s" % host
    fd = net.next_fd; net.next_fd += 1
    ip = "10.0.0.7"; net.addr2host[ip] = host
    net.fds[fd] = {"peer": TLSPeer(net, host, port), "sa": (ip, port)}
    if not emu.read_u64(B + ORIG_SLOTS["send"]):
        emu.write_u64(B + ORIG_SLOTS["send"], b.pyfunc("orig_send", lambda: (b.ev("orig_called", fn="send"), emu.get_arg(2))[1]))
    ch = client_hello(host)
    buf = emu.create_buffer(len(ch) + 16); emu.write_bytes(buf, ch)
    try:
        r = emu.call_address(B + S("rasp_hook_send"), fd, buf, len(ch), 0)
        r = r - 2**64 if r >= 2**63 else r
        b.ev("EGRESS", via="send(TLS ClientHello, SNI) -> hook 0x%X" % S("rasp_hook_send"), host=host, fd=fd, ret=r, allowed=(r != -1))
    except Exception as ex:
        b.ev("crash", fn="egress write", err=repr(ex)[:300])


def fire_rebind(b, names=("CFNetwork", "libnetwork.dylib", "Foundation")):
    """Call the fishhook add-image callback (registered by dp_rebind_symbols_all_images) for some system images."""
    emu = b.emu
    for cb in [c for c in b.addimage_cbs if c - b.B == S("dp_rebind_addimage_cb")]:
        for m in emu.modules:
            if m.name in names:
                try:
                    emu.call_address(cb, m.macho_info.image_header, m.base - m.macho_info.image_base)
                    b.ev("fishhook_cb", image=m.name, ok=True)
                except Exception as ex:
                    b.ev("fishhook_cb", image=m.name, err=repr(ex)[:150])
    b.ev("hook_slots_after_rebind", **{k: b.sym(emu.read_u64(b.B + v)) if emu.read_u64(b.B + v) else "0" for k, v in ORIG_SLOTS.items()})
