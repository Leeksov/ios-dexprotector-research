"""ObjC entry points of the network module on the Chomper bench.

The three network +load methods swizzle URL-loading APIs:
    +[ckHZ7l5jOEM6SL3ZAN load]  0x60FFC  -[NSURLSessionTask resume] <-> -resume_dxp (original IMP kept in qword_1BCEA0)
    +[m2ldvCdrE5YiA1RV9aH2LXr load] 0x62F6C  -[WKWebView loadRequest:] <-> -DEXPROTECTOR_REPLACE_2573_loadRequestDXP:
                                             (original IMP in qword_1BCEA8) and class_addMethod of
                                             webView:didReceiveAuthenticationChallenge:completionHandler: on CAPWebViewDelegationHandler
    +[lR4RIvpUMpy5TaVsbOoglz10xfUpJE load] 0x65954  +[NSURLConnection sendAsynchronousRequest:queue:completionHandler:],
                                             +sendSynchronousRequest:returningResponse:error: (exchanged), -start (original in qword_1BCEB0)

WebKit and Capacitor are not in the rootfs, so WKWebView and CAPWebViewDelegationHandler are registered here and
patched into the module's classrefs. NSURLSessionTask / NSURLConnection come from the rootfs CFNetwork when present
(a fake class is registered otherwise); their original IMPs are replaced with recorders before +load runs, so
"original called" is observable and no real URL loading code executes. Requests, URLs (real NSURL), auth challenges,
protection spaces and completion blocks are bench objects with the selectors the swizzled methods send.

resume_dxp and the WebView auth handler hand the policy check to dispatch_async on a global queue; the bench runs
those blocks synchronously (Chomper ignores dispatch_async by default).
"""
import struct

CLASSREFS = {"NSURLSessionTask": 0x1BC4C0, "WKWebView": 0x1BC4D0, "NSURLConnection": 0x1BC500}
ORIG_IMP_SLOTS = {"resume": 0x1BCEA0, "loadRequest:": 0x1BCEA8, "start": 0x1BCEB0}
CHALLENGE_SEL = "webView:didReceiveAuthenticationChallenge:completionHandler:"


class NetObjC:
    def __init__(self, b):
        self.b, self.e = b, b.emu
        self.reqs = {}          # request -> NSURL
        self.spaces = {}        # protection space -> (host, protocol, port)
        self.chal = {}          # challenge -> protection space
        self.orig = {}          # task / connection -> request
        self.calls = []         # recorded original / cancel / completion calls

    # ---------------------------------------------------------------- runtime helpers
    def cs(self, s): return self.e.create_string(s)
    def sel(self, s): return self.e.call_symbol("_sel_registerName", self.cs(s))
    def cls(self, n): return self.e.call_symbol("_objc_getClass", self.cs(n))
    def msg(self, o, s, *a): return self.e.call_symbol("_objc_msgSend", o, self.sel(s), *a)
    def selname(self, p):
        try: return self.e.read_string(self.e.call_symbol("_sel_getName", p)) if p else "nil"
        except Exception: return hex(p)

    def mkclass(self, name, sup, methods, cmethods=()):
        e = self.e
        c = e.call_symbol("_objc_allocateClassPair", sup, self.cs(name), 0)
        for s, imp, t in methods:
            e.call_symbol("_class_addMethod", c, self.sel(s), imp, self.cs(t))
        meta = e.call_symbol("_object_getClass", c)
        for s, imp, t in cmethods:
            e.call_symbol("_class_addMethod", meta, self.sel(s), imp, self.cs(t))
        e.call_symbol("_objc_registerClassPair", c)
        return c

    def recorder(self, what, ret=None):
        b = self.b
        def f():
            e = self.e
            x = [e.get_arg(i) for i in range(5)]
            rec = {"what": what, "obj": hex(x[0]), "sel": self.selname(x[1]), "args": [hex(v) for v in x[2:5]]}
            self.calls.append(rec)
            b.ev("objc_call", **rec)
            return ret() if callable(ret) else (ret if ret is not None else 0)
        return b.pyfunc("rec_" + what, f)

    def replace(self, cls, sel, imp, types, meta=False):
        c = self.e.call_symbol("_object_getClass", cls) if meta else cls
        return self.e.call_symbol("_class_replaceMethod", c, self.sel(sel), imp, self.cs(types))

    # ---------------------------------------------------------------- classes (before +load)
    def install(self):
        e, b = self.e, self.b
        nso = self.cls("NSObject")
        url_of = lambda: self.reqs.get(e.get_arg(0), 0)
        self.req_cls = self.mkclass("BenchURLRequest", nso, [("URL", b.pyfunc("BenchURLRequest.URL", url_of), "@@:")])
        mk_data = lambda: self.msg(self.cls("NSData"), "data")
        found = {}
        # NSURLSessionTask
        t = self.cls("NSURLSessionTask"); found["NSURLSessionTask"] = bool(t)
        if not t:
            t = self.mkclass("NSURLSessionTask", nso, [])
        self.replace(t, "resume", self.recorder("orig -[NSURLSessionTask resume]"), "v@:")
        self.replace(t, "cancel", self.recorder("-[NSURLSessionTask cancel]"), "v@:")
        self.task_cls = self.mkclass("BenchURLSessionTask", t, [
            ("originalRequest", b.pyfunc("task.originalRequest", lambda: self.req_for(e.get_arg(0))), "@@:")])
        # NSURLConnection
        c = self.cls("NSURLConnection"); found["NSURLConnection"] = bool(c)
        if not c:
            c = self.mkclass("NSURLConnection", nso, [])
        self.replace(c, "sendAsynchronousRequest:queue:completionHandler:",
                     self.recorder("orig +[NSURLConnection sendAsynchronousRequest:queue:completionHandler:]"), "v@:@@@?", meta=True)
        self.replace(c, "sendSynchronousRequest:returningResponse:error:",
                     self.recorder("orig +[NSURLConnection sendSynchronousRequest:returningResponse:error:]", mk_data), "@@:@^@^@", meta=True)
        self.replace(c, "start", self.recorder("orig -[NSURLConnection start]"), "v@:")
        self.replace(c, "cancel", self.recorder("-[NSURLConnection cancel]"), "v@:")
        self.conn_cls = self.mkclass("BenchURLConnection", c, [
            ("originalRequest", b.pyfunc("conn.originalRequest", lambda: self.req_for(e.get_arg(0))), "@@:")])
        # WKWebView (WebKit not in the rootfs)
        nav = lambda: self.msg(nso, "new")      # stands in for the WKNavigation the real method returns
        self.wk_cls = self.mkclass("WKWebView", nso, [
            ("loadRequest:", self.recorder("orig -[WKWebView loadRequest:]", nav), "@@:@"),
            ("setNavigationDelegate:", b.mk_stub("WKWebView.setNavigationDelegate"), "v@:@")])
        # Capacitor's WKNavigationDelegate (target of the class_addMethod)
        self.cap_cls = self.mkclass("CAPWebViewDelegationHandler", nso, [
            ("webView:didFinishNavigation:", b.mk_stub("CAP.didFinishNavigation"), "v@:@@"),
            ("webView:decidePolicyForNavigationAction:decisionHandler:", b.mk_stub("CAP.decidePolicy"), "v@:@@@?")])
        # auth challenge objects
        sp = lambda i: self.spaces.get(e.get_arg(0), (0, 0, 443))[i]
        self.space_cls = self.mkclass("BenchURLProtectionSpace", nso, [
            ("host", b.pyfunc("space.host", lambda: sp(0)), "@@:"),
            ("protocol", b.pyfunc("space.protocol", lambda: sp(1)), "@@:"),
            ("port", b.pyfunc("space.port", lambda: sp(2)), "q@:"),
            ("authenticationMethod", b.pyfunc("space.method", lambda: self.nsstr("NSURLAuthenticationMethodServerTrust")), "@@:"),
            ("serverTrust", b.pyfunc("space.trust", lambda: 0), "^v@:")])
        self.chal_cls = self.mkclass("BenchURLAuthenticationChallenge", nso, [
            ("protectionSpace", b.pyfunc("chal.space", lambda: self.chal.get(e.get_arg(0), 0)), "@@:")])
        # classrefs left nil by objc_class_fixup for classes missing from the rootfs
        patched = {}
        for n, slot in CLASSREFS.items():
            want = self.cls(n)
            if e.read_u64(b.B + slot) != want:
                e.write_u64(b.B + slot, want); patched[n] = hex(want)
        b.ev("netobjc_classes", rootfs=found, classrefs_patched=patched)
        self.install_dispatch()

    def install_dispatch(self):
        b, e = self.b, self.e
        def dasync(*a):
            blk = e.get_arg(1)
            inv = e.read_u64(blk + 16)
            if b.B <= inv < b.B + 0xD30000 and b.phase.startswith("egress"):
                b.ev("dispatch_async", invoke=b.sym(inv), run="synchronously")
                e.call_address(inv, blk)
            else:
                b.ev("dispatch_async", invoke=b.sym(inv), run="ignored") if b.verbose else None
            return 0
        b.intercept("_dispatch_async", dasync)

    # ---------------------------------------------------------------- objects
    def nsstr(self, s):
        return self.msg(self.cls("NSString"), "stringWithUTF8String:", self.cs(s))

    def url(self, s):
        u = self.msg(self.cls("NSURL"), "URLWithString:", self.nsstr(s))
        return self.msg(u, "retain")

    def request(self, s):
        r = self.msg(self.req_cls, "new"); self.reqs[r] = self.url(s); return r

    def req_for(self, obj):
        return self.orig.get(obj, 0)

    def block(self, name):
        """Global block whose invoke records (disposition, credential) or (response, data, error)."""
        b, e = self.b, self.e
        def inv():
            x = [e.get_arg(i) for i in range(4)]
            rec = {"what": "completion " + name, "args": [hex(v) for v in x[1:4]]}
            self.calls.append(rec); b.ev("objc_call", **rec)
            return 0
        desc = e.create_buffer(16); e.write_bytes(desc, struct.pack("<QQ", 0, 32))
        blk = e.create_buffer(32)
        e.write_bytes(blk, struct.pack("<QIIQQ", e.find_symbol("__NSConcreteGlobalBlock").address, 0x50000000, 0,
                                       b.pyfunc("block_" + name, inv), desc))
        return blk

    def imps(self):
        """Current IMPs of the swizzled selectors (module-owned = hooked)."""
        e, b = self.e, self.b
        def im(c, s, meta=False):
            k = e.call_symbol("_object_getClass", c) if meta else c
            m = e.call_symbol("_class_getInstanceMethod", k, self.sel(s))
            return b.sym(e.call_symbol("_method_getImplementation", m)) if m else "-"
        cap = e.call_symbol("_class_getInstanceMethod", self.cap_cls, self.sel(CHALLENGE_SEL))
        return {"-[NSURLSessionTask resume]": im(self.cls("NSURLSessionTask"), "resume"),
                "-[WKWebView loadRequest:]": im(self.wk_cls, "loadRequest:"),
                "-[CAPWebViewDelegationHandler %s]" % CHALLENGE_SEL: b.sym(e.call_symbol("_method_getImplementation", cap)) if cap else "-",
                "+[NSURLConnection sendAsynchronousRequest:queue:completionHandler:]": im(self.cls("NSURLConnection"), "sendAsynchronousRequest:queue:completionHandler:", True),
                "+[NSURLConnection sendSynchronousRequest:returningResponse:error:]": im(self.cls("NSURLConnection"), "sendSynchronousRequest:returningResponse:error:", True),
                "-[NSURLConnection start]": im(self.cls("NSURLConnection"), "start"),
                "orig_slots": {k: b.sym(e.read_u64(b.B + v)) if e.read_u64(b.B + v) else "0" for k, v in ORIG_IMP_SLOTS.items()}}


def setup(e):
    """Register the fake classes before the module's +load methods run."""
    def pre(b):
        b.netobjc = NetObjC(b); b.netobjc.install()
    e.pre_objc.append(pre)
    def gate(b):
        # sub_136C94 = strncmp: the swizzled methods compare port and scheme against decrypted literals
        def f(uc, a, s_, u):
            if b.phase.startswith("egress"):
                rd = lambda p: (b.emu.read_bytes(p, 8).split(b"\0")[0].decode(errors="replace") if p else None)
                b.ev("strncmp_gate", a=rd(b.emu.get_arg(0)), b=rd(b.emu.get_arg(1)), n=b.emu.get_arg(2), by=b.sym(uc.reg_read(b.REG_LR)))
        b.emu.add_hook(b.B + 0x136C94, f)
    e.post_instrument.append(gate)
    e.pre_init.append(lambda b: b.ev("swizzle_state", **b.netobjc.imps()))


def drive(b, api, url, port=443, protocol="https", nil_error=False):
    """Call one swizzled API and record the verdict (EGRESS event)."""
    o = b.netobjc
    host = url.split("/")[2].split(":")[0]
    b.phase = "egress:%s:%s" % (api, host)
    n0 = len(o.calls)
    ret = None
    try:
        if api == "resume":
            t = o.msg(o.task_cls, "new"); o.orig[t] = o.request(url)
            o.msg(t, "resume")
        elif api == "loadRequest":
            wv = o.msg(o.wk_cls, "new")
            ret = o.msg(wv, "loadRequest:", o.request(url))
        elif api == "auth":
            h = o.msg(o.cap_cls, "new")
            sp = o.msg(o.space_cls, "new"); o.spaces[sp] = (o.nsstr(host), o.nsstr(protocol), port)
            ch = o.msg(o.chal_cls, "new"); o.chal[ch] = sp
            o.msg(h, CHALLENGE_SEL, o.msg(o.wk_cls, "new"), ch, o.block("auth"))
        elif api == "conn_async":
            o.msg(o.cls("NSURLConnection"), "sendAsynchronousRequest:queue:completionHandler:", o.request(url), 0, o.block("async"))
        elif api == "conn_sync":
            resp, err = (0, 0) if nil_error else (o.e.create_buffer(8), o.e.create_buffer(8))
            for p in (resp, err):
                if p: o.e.write_u64(p, 0)
            ret = o.msg(o.cls("NSURLConnection"), "sendSynchronousRequest:returningResponse:error:", o.request(url), resp, err)
            eo = o.e.read_u64(err) if err else 0
            if eo:
                dom = o.e.read_string(o.msg(o.msg(eo, "domain"), "UTF8String"))
                c = o.msg(eo, "code"); b.ev("nserror", domain=dom, code=c - 2**64 if c >= 2**63 else c)
        elif api == "conn_start":
            c = o.msg(o.conn_cls, "new"); o.orig[c] = o.request(url)
            o.msg(c, "start")
    except Exception as ex:
        b.ev("crash", fn="drive " + api, err=repr(ex)[:300])
        return
    calls = o.calls[n0:]
    whats = [c["what"] for c in calls]
    orig = any(w.startswith("orig ") for w in whats)
    cancel = any(w.endswith(" cancel]") for w in whats)
    auth = [c for c in calls if c["what"] == "completion auth"]
    if api == "auth":
        disp = int(auth[0]["args"][0], 16) if auth else None
        allowed = disp == 1
        detail = {"disposition": disp, "meaning": {1: "PerformDefaultHandling", 2: "CancelAuthenticationChallenge"}.get(disp, "none")}
    elif api in ("loadRequest", "conn_sync"):
        allowed = orig and bool(ret)
        detail = {"ret": hex(ret or 0)}
    else:
        allowed = orig and not cancel
        detail = {}
    b.ev("EGRESS", via=api, host=host, url=url, allowed=allowed, original_called=orig, cancel_called=cancel, calls=whats, **detail)
