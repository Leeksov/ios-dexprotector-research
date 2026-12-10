#!/usr/bin/env python3
"""Print the nanopb descriptors found by pb_extract.py and check them against the schema.

For every descriptor: tag, nanopb type (LTYPE), label (HTYPE), allocation (ATYPE), data
offset and size in the C struct, and the submessage descriptor. --check compares each
message of tools/telemetry/dexprotector_telemetry.proto that carries a descriptor address
comment (`// 0x1B9950...`) with the descriptor: field numbers, repeated / oneof, scalar
width (32 / 64 bit, bool) and the submessage type.

    python3 tools/telemetry/pb_extract.py
    python3 tools/telemetry/pbdesc.py [descs.json] [--check tools/telemetry/dexprotector_telemetry.proto]
"""
import argparse, json, os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE)); sys.path.insert(0, HERE)
import dpenv
from pb_extract import decode_fields

LT = {0: "bool", 1: "varint", 2: "uvarint", 3: "svarint", 4: "fixed32", 5: "fixed64", 6: "bytes", 7: "string",
      8: "submsg", 9: "submsg_cb", 10: "extension", 11: "fixed_length_bytes"}
HT = {0: "required", 0x10: "optional", 0x20: "repeated", 0x30: "oneof"}
AT = {0: "static", 0x80: "pointer", 0x40: "callback"}


def fields(d):
    out, _ = decode_fields(d["words"], d["cnt"])
    si = 0
    for f in out:
        f["lt"] = LT.get(f["type"] & 15, f["type"] & 15); f["ht"] = HT[f["type"] & 0x30]; f["at"] = AT.get(f["type"] & 0xC0, "?")
        f["sub"] = None
        if f["lt"] in ("submsg", "submsg_cb"):
            f["sub"] = d["subs"][si] if si < len(d["subs"]) else None; si += 1
    return out


def dump(ds):
    L = []
    for d in ds:
        L.append("desc 0x%X  field_info 0x%X  fields %d  largest tag %d  callback 0x%X" % (d["desc"], d["fi"], d["cnt"], d["largest"], d["cb"]))
        for f in fields(d):
            L.append("   %3d %-9s %-8s %-8s off=0x%x size=%d%s" % (f["tag"], f["lt"], f["ht"], f["at"], f["off"], f["size"],
                                                               " -> 0x%X" % f["sub"] if f["sub"] else ""))
    return "\n".join(L)


# ------------------------------------------------------------------ schema check
SCALAR = {"int32": ("varint", 4), "int64": ("varint", 8), "uint32": ("uvarint", 4), "uint64": ("uvarint", 8),
          "sint32": ("svarint", 4), "sint64": ("svarint", 8), "bool": ("bool", 1), "fixed32": ("fixed32", 4),
          "fixed64": ("fixed64", 8), "sfixed32": ("fixed32", 4), "sfixed64": ("fixed64", 8), "float": ("fixed32", 4),
          "double": ("fixed64", 8), "string": ("string", None), "bytes": ("bytes", None)}


def parse_proto(path):
    msgs = {}; addr_of = {}; cur = None; addr = None; oneof = False
    for line in open(path, encoding="utf-8"):
        s = line.split("//")[0].strip(); c = line.strip()
        m = re.match(r"//\s*0x([0-9A-Fa-f]+)", c)
        if m:
            addr = int(m.group(1), 16); continue
        m = re.match(r"message\s+(\w+)", s)
        if m:
            cur = m.group(1); msgs[cur] = {"addr": addr, "fields": {}}; addr = None; continue
        if s.startswith("oneof"):
            oneof = True; continue
        if s == "}":
            if oneof:
                oneof = False
            else:
                cur = None
            continue
        m = re.match(r"(repeated\s+)?([\w.]+)\s+\w+\s*=\s*(\d+)", s)
        if m and cur:
            msgs[cur]["fields"][int(m.group(3))] = dict(rep=bool(m.group(1)), type=m.group(2), oneof=oneof)
    for k, v in msgs.items():
        if v["addr"] is not None:
            addr_of[k] = v["addr"]
    return msgs, addr_of


def check(ds, proto):
    msgs, addr_of = parse_proto(proto)
    by = {d["desc"]: d for d in ds}
    bad = []
    for name, m in msgs.items():
        a = m["addr"]
        if a is None:
            bad.append("%s: no descriptor address in the schema" % name); continue
        d = by.get(a)
        if not d:
            bad.append("%s: no descriptor at 0x%X" % (name, a)); continue
        fs = {f["tag"]: f for f in fields(d)}
        if set(fs) != set(m["fields"]):
            bad.append("%s: tags differ (descriptor %s, schema %s)" % (name, sorted(fs), sorted(m["fields"])))
        for t, pf in m["fields"].items():
            f = fs.get(t)
            if not f:
                continue
            if pf["rep"] != (f["ht"] == "repeated"):
                bad.append("%s.%d: repeated mismatch" % (name, t))
            if pf["oneof"] != (f["ht"] == "oneof"):
                bad.append("%s.%d: oneof mismatch" % (name, t))
            if pf["type"] in SCALAR:
                lt, size = SCALAR[pf["type"]]
                if f["lt"] != lt or (size and f["at"] == "static" and f["size"] != size):
                    bad.append("%s.%d: %s vs descriptor %s/%d" % (name, t, pf["type"], f["lt"], f["size"]))
            else:
                if f["lt"] not in ("submsg", "submsg_cb") or addr_of.get(pf["type"]) != f["sub"]:
                    bad.append("%s.%d: submessage %s vs descriptor 0x%X" % (name, t, pf["type"], f["sub"] or 0))
    unused = sorted(set(by) - {m["addr"] for m in msgs.values()})
    for u in unused:
        bad.append("descriptor 0x%X has no message in the schema" % u)
    return len(msgs), bad


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("descs", nargs="?", default=dpenv.work("telemetry", "descs.json"))
    ap.add_argument("--check", nargs="?", const=os.path.join(HERE, "dexprotector_telemetry.proto"))
    ap.add_argument("-q", "--quiet", action="store_true", help="do not print the descriptors")
    a = ap.parse_args()
    ds = json.load(open(a.descs))
    if not a.quiet:
        print(dump(ds))
    print("%d descriptors" % len(ds))
    if a.check:
        n, bad = check(ds, a.check)
        for b in bad:
            print("MISMATCH " + b)
        print("schema check: %d messages, %d mismatches" % (n, len(bad)))
        sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
