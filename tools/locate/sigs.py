"""Function and global fingerprints, used to carry names from a reference build to a new one.

A function is described by build-independent tokens:
  s:<text>   plaintext of each dp_string_decrypt call site in the function
  o:<sel>    selector names loaded from __objc_selrefs (decrypted __content7 names)
  i:<sym>    imported symbols used through the GOT, class-ref slots or __stubs
  k:<name>   calls to functions that the locator identifies structurally
  n:svcN     number of raw SVC instructions
and, during matching, by the matched identities of its callees (c:) and callers (p:).
Matching is a mutual-best weighted Jaccard over these tokens, iterated with
call-graph propagation (a matched pair with exactly one unmatched callee or
caller on each side pairs those too). A global is matched by the set of
matched functions that reference its exact address.
"""
import collections

WEIGHT = {"s": 3.0, "o": 2.0, "k": 2.0, "i": 1.0, "n": 1.0, "c": 1.0, "p": 1.0}
MIN_SCORE, MIN_GAP = 0.5, 0.1
STRUCTURAL = ("InitFunc_", "hook_", "dp_bootstrap_lazy_init", "dp_string_decrypt", "wb_aes_cbc_decrypt",
              "wb_aes_kwp_unwrap", "mbedtls_hkdf", "dp_decrypt_section", "mbedtls_gcm_auth_decrypt",
              "dp_parse_config_tlv", "dp_load_runtime_config", "wb_get_tables", "wb_set_tables", "rasp_jwe_build",
              "-[", "+[")


def is_structural(name):
    return name.startswith(STRUCTURAL)


def features(L):
    """{func: {"t": set(tokens), "c": [callees in call order], "p": set(callers)}} for the build in Locator L."""
    s, m = L.s, L.m
    known = {a: n for n, a in L.sym.items() if is_structural(n)}
    selrefs = m.section("__DATA", "__objc_selrefs") if m.has_section("__DATA", "__objc_selrefs") else (0, 0)
    reb = m.rebased_targets()
    F = {f: {"t": set(), "c": [], "p": set()} for f in s.starts}
    for e, f, va in L.sites:
        t = L.strings.get(e)
        if t:
            F[f]["t"].add("s:" + t.decode("latin1"))
    for ea, f, tgt, size, st, kind in s.refs:
        if f is None:
            continue
        if kind == "adr" and tgt in F and tgt != f:      # address-taken function: treated like a callee
            if tgt not in F[f]["c"]:
                F[f]["c"].append(tgt)
            F[tgt]["p"].add(f)
        elif kind == "mem" and tgt in L.imports:
            F[f]["t"].add("i:" + L.imports[tgt])
        elif kind == "mem" and selrefs[0] <= tgt < selrefs[0] + selrefs[1]:
            nm = L.objc_va.get(reb.get(tgt))
            if nm:
                F[f]["t"].add("o:" + nm)
    for ea, f, t, a in s.calls:
        if f is None:
            continue
        if t in L.stubs:
            nm = L.imports.get(L.stubs[t]) or L.bound.get(L.stubs[t])
            if nm:
                F[f]["t"].add("i:" + nm)
        elif t in F:
            if t in known and t != f:
                F[f]["t"].add("k:" + known[t])
            if t not in F[f]["c"]:
                F[f]["c"].append(t)
            F[t]["p"].add(f)
    for ea, f in s.svcs:
        if f is not None:
            F[f].setdefault("svc", 0)
            F[f]["svc"] += 1
    for f, v in F.items():
        if v.get("svc"):
            v["t"].add("n:svc%d" % v["svc"])
    return F


def global_users(L, addrs):
    out = collections.defaultdict(set)
    want = set(addrs)
    for ea, f, tgt, size, st, kind in L.s.refs:
        if tgt in want and f is not None:
            out[tgt].add(f)
    return out


def data_targets(L):
    """{func: {section: sorted distinct data addresses referenced}} for rank tie-breaks."""
    out = collections.defaultdict(lambda: collections.defaultdict(set))
    for ea, f, tgt, size, st, kind in L.s.refs:
        if f is not None and L.m.segment_of(tgt) == "__DATA":
            out[f][L.m.section_of(tgt)].add(tgt)
    return {f: {k: sorted(v) for k, v in d.items()} for f, d in out.items()}


def rank(dt, f, addr, sect):
    lst = dt.get(f, {}).get(sect, [])
    return [lst.index(addr), len(lst)] if addr in lst else None


def make(L, names, data_names):
    """Reference signature file for the build in L. names/data_names: {name: address}."""
    F = features(L)
    byaddr = {}
    for n, a in names.items():
        if a in F:
            byaddr.setdefault(a, n)
    funcs = {}
    for f, v in F.items():
        funcs["%#x" % f] = {"name": byaddr.get(f), "t": sorted(v["t"]), "c": ["%#x" % c for c in v["c"]]}
    users = global_users(L, data_names.values())
    dt = data_targets(L)
    gl = {}
    for n, a in data_names.items():
        sect = L.m.section_of(a)
        gl[n] = {"addr": "%#x" % a, "users": sorted("%#x" % u for u in users.get(a, ())),
                 "rank": {"%#x" % u: rank(dt, u, a, sect) for u in users.get(a, ())}}
    return {"functions": funcs, "globals": gl}


def _score(A, B):
    inter = sum(WEIGHT[t[0]] for t in A & B)
    union = sum(WEIGHT[t[0]] for t in A | B)
    return inter / union if union else 0.0


def match(F, L, ref):
    R = {int(k, 16): {"name": v["name"], "t": set(v["t"]), "c": [int(c, 16) for c in v["c"]],
                      "struct": v.get("struct", [])} for k, v in ref["functions"].items()}
    for ra, r in R.items():
        r["p"] = set()
    for ra, r in R.items():
        for c in r["c"]:
            if c in R:
                R[c]["p"].add(ra)
    mp, rev = {}, {}

    def assign(ra, na):
        if ra in mp or na in rev:
            return False
        mp[ra], rev[na] = na, ra
        return True

    for ra, r in R.items():
        for n in r["struct"]:
            if n in L.sym:
                assign(ra, L.sym[n])
                break
    while True:
        changed = False
        # token matching with relational tokens
        TR = {ra: r["t"] | {"c:%x" % mp[c] for c in r["c"] if c in mp} | {"p:%x" % mp[p] for p in r["p"] if p in mp}
              for ra, r in R.items() if ra not in mp}
        TN = {na: v["t"] | {"c:%x" % c for c in v["c"] if c in rev} | {"p:%x" % p for p in v["p"] if p in rev}
              for na, v in F.items() if na not in rev}
        index = collections.defaultdict(set)
        for na, t in TN.items():
            for tok in t:
                index[tok].add(na)
        best_r = {}
        for ra, t in TR.items():
            if not t:
                continue
            cands = set()
            for tok in t:
                if len(index[tok]) <= 50:
                    cands |= index[tok]
            sc = sorted(((_score(t, TN[na]), na) for na in cands), reverse=True)
            if sc and sc[0][0] >= MIN_SCORE and (len(sc) == 1 or sc[0][0] - sc[1][0] >= MIN_GAP):
                best_r[ra] = sc[0]
        by_new = collections.defaultdict(list)
        for ra, (sc, na) in best_r.items():
            by_new[na].append((sc, ra))
        for na, lst in by_new.items():
            lst.sort(reverse=True)
            if len(lst) == 1 or lst[0][0] - lst[1][0] >= MIN_GAP:
                changed |= assign(lst[0][1], na)
        # call-graph propagation: a single unmatched callee / caller on both sides
        for ra, na in list(mp.items()):
            rc = [c for c in R[ra]["c"] if c not in mp]
            nc = [c for c in F[na]["c"] if c not in rev]
            if len(rc) == 1 and len(nc) == 1:
                changed |= assign(rc[0], nc[0])
            elif rc and len(rc) == len(nc) and len(R[ra]["c"]) == len(F[na]["c"]):
                if all((c in mp) == (d in rev) and (c not in mp or mp[c] == d)
                       for c, d in zip(R[ra]["c"], F[na]["c"])):
                    for c, d in zip(rc, nc):
                        changed |= assign(c, d)
            rp = [p for p in R[ra]["p"] if p not in mp]
            np_ = [p for p in F[na]["p"] if p not in rev]
            if len(rp) == 1 and len(np_) == 1:
                changed |= assign(rp[0], np_[0])
        if not changed:
            break
    found = {r["name"]: mp[ra] for ra, r in R.items() if r["name"] and ra in mp}
    total = sum(1 for r in R.values() if r["name"])
    # globals
    gl = {}
    gref = ref.get("globals", {})
    cand_users = collections.defaultdict(set)
    for ea, f, tgt, size, st, kind in L.s.refs:
        if f in rev:
            cand_users[tgt].add(rev[f])
    taken = set()
    dt = data_targets(L)
    for n, g in sorted(gref.items()):
        U = set(int(u, 16) for u in g["users"]) & set(mp)    # only users that have a counterpart
        if not U:
            continue
        rk = {int(u, 16): v for u, v in g.get("rank", {}).items()}

        def bonus(t, us):
            sect = L.m.section_of(t)
            return 0.01 * sum(1 for u in U & us if rk.get(u) and rank(dt, mp[u], t, sect) == rk[u])
        sc = sorted(((len(U & us) / len(U | us) + bonus(t, us), t) for t, us in cand_users.items() if U & us),
                    reverse=True)
        if len(sc) > 1 and sc[0][0] - sc[1][0] >= 0.005:
            sc = sc[:1]
        if sc and sc[0][0] >= 0.5 and (len(sc) == 1 or sc[0][0] - sc[1][0] >= MIN_GAP) and sc[0][1] not in taken:
            gl[n] = sc[0][1]
            taken.add(sc[0][1])
    return found, gl, (len(found), total, len(gl), sum(1 for g in gref.values() if g["users"]))
