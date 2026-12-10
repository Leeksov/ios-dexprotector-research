import re, os, json
HERE = os.path.dirname(os.path.abspath(__file__))
rows = []
for name in open(os.path.join(HERE, "runs/list.txt")).read().split():
    L = open(os.path.join(HERE, "runs", name + ".log")).read()
    desc = re.search(r"=== scenario \S+: (.*)", L).group(1)
    g = lambda pat: re.findall(pat, L)
    eg = g(r"EGRESS via=(\S+).*?allowed=(\w+)")
    probe = g(r"ret fn=net_resolve_and_probe .*? ret=(0x\w+)")
    probe = [{"0x1": "1 pass", "0x0": "0 fail", "0xffffffff": "-1 dns"}.get(p, p) for p in probe]
    ct = g(r"ret fn=ct_verify_sct .*? ret=(0x\w+)")
    finds = g(r"ret fn=ct_find_log .*? ret=(0x\w+)")
    rep = g(r"net_report_build\(evt20\) args=\[[^\]]*'(0x\w+)', '(0x\w+)'\]")
    pinrep = g(r"rasp_net_pin_report args=\[[^\]]*'(0x\w+)', '(0x\w+)'\]")
    tel = g(r"TELEMETRY_EVENT evt_type=(\d+)")
    vpn = g(r"ret fn=rasp_check_vpn_proxy .*? ret=(0x\w+)")
    st = g(r"SecTrustEvaluateWithError result=(\w+)")
    prox = g(r"proxy_request line=(.*)")
    crash = g(r"crash fn=(.*?) err=(.*)")
    hooks = len(g(r"ret fn=dp_rebind_symbols_all_images"))
    rows.append(dict(scenario=name, desc=desc, hooks_rebound=hooks, egress=eg, probe=probe,
                     ct_find=["hit" if f != "0x0" else "miss" for f in finds], ct_verify=ct,
                     report_evt20=[{"entry_flags": a, "reaction": b} for a, b in rep],
                     report_pin=[{"subdomain": a, "reaction": b} for a, b in pinrep], telemetry_evt=tel,
                     vpn=vpn, sectrust=st, proxy=prox, crash=crash))
json.dump(rows, open(os.path.join(HERE, "runs/matrix.json"), "w"), indent=1)
out = ["| scenario | setup | fishhook calls | probe | CT (find/verify) | SecTrust | proxy/VPN | report (evt, reaction) | verdict |", "|---|---|---|---|---|---|---|---|---|"]
for r in rows:
    rep = ", ".join("evt20 r=%s" % int(x["reaction"], 16) for x in r["report_evt20"]) + ", ".join("evt19 r=%s" % int(x["reaction"], 16) for x in r["report_pin"])
    pv = ("CONNECT via proxy; " if r["proxy"] else "") + ("vpn=%s" % ",".join(r["vpn"]) if r["vpn"] else "")
    v = "; ".join("%s %s" % (a.split("(")[0].split("->")[0], "ALLOW" if b == "True" else "DENY") for a, b in r["egress"]) or "-"
    if r["crash"]: v += " (crash: %s)" % r["crash"][0][1][:60]
    out.append("| %s | %s | %d | %s | %s / %s | %s | %s | %s | %s |" % (r["scenario"], r["desc"], r["hooks_rebound"], ",".join(r["probe"]) or "-",
               ",".join(r["ct_find"]) or "-", ",".join(r["ct_verify"]) or "-", ",".join(r["sectrust"]) or "-", pv or "-", rep or "-", v))
open(os.path.join(HERE, "runs/matrix.md"), "w").write("\n".join(out) + "\n")
print("\n".join(out))
