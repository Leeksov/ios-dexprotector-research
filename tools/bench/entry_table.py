#!/usr/bin/env python3
"""Second table of data/bench/results_network.md (ObjC entry points and config tags).

Reads the per-scenario result files that runnet.sh writes into tools/bench/runs/
(<name>.json from --json, <name>.log for the scenario description) and prints one
Markdown row per scenario: entry point, strncmp gates inside the hook, probe result,
connections, proxy use and ClientHello, telemetry report, original IMP calls and the
verdict. matrix.py builds the first table (fishhook paths) from the same runs.

    bash tools/bench/runnet.sh
    python3 tools/bench/entry_table.py [--runs DIR] [scenario ...]

Without scenario names it takes every netO_*, net28_* and net29_* scenario listed in
<runs>/list.txt, in that order.
"""
import argparse, json, os, re

HERE = os.path.dirname(os.path.abspath(__file__))
PROBE = {"0x1": "pass", "0x0": "fail", "0xffffffff": "dns fail", "0xffffffffffffffff": "dns fail"}


def desc_of(runs, n):
    p = os.path.join(runs, n + ".log")
    if os.path.exists(p):
        m = re.search(r"=== scenario \S+: (.*)", open(p).read())
        if m:
            return m.group(1).strip()
    return ""


def row(runs, n):
    p = os.path.join(runs, n + ".json")
    if not os.path.exists(p):
        return "| %s | (no result) |||||||||" % n
    ev = json.load(open(p))["events"]
    eg = [e for e in ev if e["kind"] == "EGRESS"]
    egp = [e for e in ev if e["phase"].startswith("egress")]
    gates = ["%s=%s" % (e["a"], e["b"]) for e in egp if e["kind"] == "strncmp_gate" and "197694" not in e["by"]]
    probes = [e["ret"] for e in egp if e["kind"] == "ret" and e["fn"] == "net_resolve_and_probe"]
    conns = ["%s:%d" % (e["ip"], e["port"]) for e in egp if e["kind"] == "sock" and e.get("op") == "connect"]
    viaprox = any(e.get("via_proxy") for e in egp if e["kind"] == "sock" and e.get("op") == "connect")
    cfg = next((e for e in ev if e["kind"] == "cfg_state"), {})
    rep = []
    for t in [e["evt_type"] for e in egp if e["kind"] == "TELEMETRY_EVENT"]:
        mode = (cfg.get("policyA", {}) if t == 20 else cfg.get("policyB", {})).get("mode")
        rep.append("evt%s r=%s" % (t, 1 if mode == 1 else 2))
    crash = [e for e in egp if e["kind"] == "crash"]
    if eg:
        g = eg[-1]
        calls = ", ".join(g.get("calls", [])) or "-"
        via = g["via"]
        if "disposition" in g:
            verdict = ("ALLOW" if g["allowed"] else "DENY") + " (disposition %s %s)" % (g["disposition"], g["meaning"])
        elif "ret" in g and via in ("loadRequest", "conn_sync"):
            verdict = ("ALLOW" if g["allowed"] else "DENY") + " (ret %s)" % ("nil" if g["ret"] == "0x0" else "object")
        elif via.startswith("nw") or via.startswith("send"):
            verdict = "%s %s" % (via.split(" ")[0], "ALLOW" if g["allowed"] else "DENY"); calls = "-"
        else:
            verdict = "ALLOW" if g["allowed"] else "DENY"
    else:
        via, calls, verdict = "-", "-", "no return"
    if crash:
        m = re.search(r"ios_runtime!(0x[0-9a-f]+)", crash[0]["err"])
        verdict += " (crash at %s)" % (m.group(1) if m else crash[0]["err"][:60])
    hello = [e for e in egp if e["kind"] == "client_hello"]
    path = ("CONNECT via proxy" if viaprox else "direct") + \
        ("; ClientHello %d suites, first %s" % (hello[0]["n_suites"], hello[0]["suites"].split(",")[0]) if hello else "")
    return "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
        n, desc_of(runs, n), via, ", ".join(gates) or "-", ", ".join(PROBE.get(x, x) for x in probes) or "-",
        ", ".join(conns) or "-", path, ", ".join(rep) or "-", calls, verdict)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--runs", default=os.path.join(HERE, "runs"))
    ap.add_argument("names", nargs="*")
    a = ap.parse_args()
    names = a.names or [n for n in open(os.path.join(a.runs, "list.txt")).read().split()
                        if re.match(r"net(O_|28_|29_)", n)]
    print("| scenario | setup | entry point | gates (strncmp) | probe(s) | connects | path / probe ClientHello | report (evt, reaction) | calls seen | verdict |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for n in names:
        print(row(a.runs, n))


if __name__ == "__main__":
    main()
