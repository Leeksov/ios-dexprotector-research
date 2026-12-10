#!/usr/bin/env python3
"""Decode DexProtector iOS telemetry artifacts (no protobuf library needed).

python3 tools/telemetry/dpdecode.py <file> [<file> ...]
python3 tools/telemetry/dpdecode.py --kind incident body.bin
python3 tools/telemetry/dpdecode.py sealed.bin --keys seal_keys.json
python3 tools/telemetry/dpdecode.py sealed.bin --server-key <x25519 private key, hex>
python3 tools/telemetry/dpdecode.py crash.ips              # sealed blob carried in x0-x28
python3 tools/telemetry/dpdecode.py --hex 811500           # event TLV buffer

Recognised inputs (auto-detected, or forced with --kind):
  request     plaintext HTTP request "POST /api/send" (headers + Incident body); the Signature
              header is checked against HMAC-SHA256(unhex(API token), body)
  queue       pb-<id>.pb: QueueRecord + MD5 trailer
  state       .dexp-queue.s: UploaderState + MD5 trailer
  iuid        .iuid0xdd: 16-byte install id
  version     .incidents.r.00/version
  sealed      rasp_evt_seal output (01 | key id | len | eph_pub | tag | ct | padding)
  ips         Apple crash report (.ips JSON) whose crashed thread carries a sealed blob in x0-x28
  incident    raw Incident message
  tlv         event buffer (raw bytes or the hex string found in ObserveReport/ThreatReport.event)
"""
import sys, os, re, json, hmac, hashlib, struct, argparse, datetime

API_TOKEN = "bb3687395901ec5578cc43d61f8c74d113a0ab7a3d5958093c921391c545cd04"
SEAL_PUBKEY = "582f5b94875dbb3f047003a672bea9d29b42c78c5b928f2483ddf5a79c2cdb2f"   # X25519, 0x1BCCBA
SEAL_KEY_ID = b"\x02\x00"                                                            # 0x1BCCB8

# --------------------------------------------------------------------------- schema
# message -> {field: (name, type, label, submessage)}; type: varint, sint, bool, string, bytes, msg
S, B, V, U, BO, M = "string", "bytes", "varint", "uvarint", "bool", "msg"
SCHEMA = {
    "Incident": {1: ("schema_version", V), 2: ("status", S), 3: ("session_id", S), 4: ("install_id", S),
                 5: ("incident_id", S), 6: ("app_id", S), 7: ("f7", S), 8: ("bundle_id", S), 9: ("f9", S),
                 10: ("device", S), 11: ("f11", M, "DeviceInfo"), 12: ("timestamp_ms", U), 13: ("platform", S),
                 14: ("os_version", S), 15: ("f15", U), 16: ("sdk_build", S), 17: ("f17", M, "Payload17"),
                 18: ("observe", M, "ObserveReport"), 19: ("pin", M, "NetworkReport"), 20: ("ct", M, "NetworkReport"),
                 21: ("enforce", M, "EnforceReport"), 22: ("link_user", M, "LinkUser"), 23: ("tags[]", M, "Tag"),
                 24: ("f24", M, "Payload24"), 25: ("app_version", S), 26: ("app_build", S), 27: ("sdk_commit", S),
                 28: ("bundle_id_runtime", S)},
    "DeviceInfo": {i: ("f%d" % i, V if i == 10 else S) for i in range(1, 12)},
    "ObserveReport": {1: ("code", V), 2: ("event", S)},
    "EnforceReport": {1: ("f1", M, "Report96B8"), 2: ("threat", M, "ThreatReport"), 3: ("f3", M, "Report9718")},
    "ThreatReport": {1: ("code", V), 2: ("event", S), 3: ("f3[]", S), 4: ("f4[]", M, "KeyValues")},
    "Report96B8": {1: ("f1", S), 2: ("f2[]", S), 3: ("f3", S), 4: ("f4[]", M, "KeyValues")},
    "KeyValues": {1: ("key", S), 2: ("values[]", S)},
    "Report9718": {1: ("f1", B), 2: ("f2", U), 3: ("f3", U)},
    "NetworkReport": {1: ("time", S), 2: ("host", S), 3: ("port", V), 4: ("f4", BO), 5: ("chain[]", B),
                      6: ("pins[]", B), 7: ("check", V), 8: ("f8", S), 9: ("mode", V)},
    "LinkUser": {1: ("user_id", S), 2: ("f2", V)},
    "Tag": {1: ("key", S), 2: ("value", S)},
    "Payload17": {1: ("list", M, "Payload17List"), 2: ("text", M, "Payload17Text"), 3: ("f3", V), 4: ("f4", V)},
    "Payload17List": {1: ("items[]", M, "Payload17Item")},
    "Payload17Item": {1: ("f1", S), 2: ("f2", B), 3: ("f3", V), 4: ("f4", V), 5: ("f5", S),
                      6: ("f6[]", M, "Payload17Flag"), 7: ("f7[]", M, "Payload17Entry"), 8: ("f8", V)},
    "Payload17Flag": {1: ("f1", S), 2: ("f2", BO)},
    "Payload17Entry": {1: ("f1", S), 2: ("f2", V), 3: ("f3", V), 4: ("f4", V), 5: ("f5", BO)},
    "Payload17Text": {1: ("f1", V), 2: ("f2", S)},
    "Payload24": {i: ("f%d" % i, M, "Payload24Slot") for i in range(1, 9)},
    "Payload24Slot": {1: ("a", M, "Payload24A"), 2: ("b", M, "Payload24B")},
    "Payload24A": {1: ("f1", B), 2: ("f2", U), 3: ("f3", U)},
    "Payload24B": {1: ("f1", B)},
    "QueueRecord": {1: ("id", S), 2: ("route", S), 3: ("incident", M, "Incident")},
    "UploaderState": {1: ("first_time_ms", U), 2: ("try_count", V), 3: ("f3", S), 4: ("previous_http_status", V),
                      5: ("previous_error", V)},
    "SignedLogList": {1: ("f1", U), 2: ("f2", U), 3: ("f3", B), 4: ("f4", U), 5: ("f5", B), 6: ("f6", B)},
}
ROUTES = {17: "f17", 18: "observe", 19: "pin", 20: "ct", 21: "enforce", 22: "link_user", 24: "f24"}


def varint(b, i):
    r = s = 0
    while True:
        c = b[i]; i += 1
        r |= (c & 0x7F) << s; s += 7
        if c < 0x80:
            return r, i


def decode(buf, msg):
    """Decode buf as message `msg`; returns an ordered dict. Unknown fields are kept as raw hex."""
    out = {}
    sch = SCHEMA[msg]
    i = 0
    while i < len(buf):
        key, i = varint(buf, i)
        f, wt = key >> 3, key & 7
        if wt == 0:
            v, i = varint(buf, i)
        elif wt == 2:
            n, i = varint(buf, i)
            v = buf[i:i + n]; i += n
        elif wt == 1:
            v = buf[i:i + 8]; i += 8
        elif wt == 5:
            v = buf[i:i + 4]; i += 4
        else:
            raise ValueError("wire type %d at %d" % (wt, i))
        spec = sch.get(f)
        if spec is None:
            out["#%d" % f] = v if isinstance(v, int) else v.hex()
            continue
        name, typ = spec[0], spec[1]
        if typ in (V,):
            v = v - (1 << 64) if v >= 1 << 63 else v
        elif typ == BO:
            v = bool(v)
        elif typ == S:
            v = v.decode("utf-8", "replace")
        elif typ == B:
            v = v.decode() if v and all(32 <= c < 127 or c in (9, 10, 13) for c in v) else v.hex()
        elif typ == M:
            v = decode(v, spec[2])
        if name.endswith("[]"):
            out.setdefault(name[:-2], []).append(v)
        else:
            out[name] = v
    return out


def annotate(inc):
    """Add human-readable helpers to a decoded Incident."""
    if "timestamp_ms" in inc:
        inc["timestamp_utc"] = datetime.datetime.utcfromtimestamp(inc["timestamp_ms"] / 1000).isoformat() + "Z"
    for k in ("session_id", "install_id", "incident_id"):
        if k in inc:
            t = uuid_time(inc[k])
            if t: inc[k + "_time_utc"] = t
    for path in (("observe",), ("enforce", "threat")):
        node = inc
        for p in path:
            node = node.get(p, {}) if isinstance(node, dict) else {}
        if isinstance(node, dict) and "event" in node:
            node["event_tlv"] = tlv(bytes.fromhex(node["event"]))
    route = [k for k in ROUTES.values() if k in inc]
    if route:
        inc["route"] = route[0]
    return inc


def uuid_time(u):
    """Time-ordered UUIDs (dp_uuid_time_new, 0x161A18) start with a 48-bit Unix millisecond clock."""
    h = u.replace("-", "")
    if len(h) != 32: return None
    ms = int(h[:12], 16)
    if not 1.5e12 < ms < 4e12: return None
    return datetime.datetime.utcfromtimestamp(ms / 1000).isoformat() + "Z"


def tlv(b):
    """Event buffer records (rasp_evt_put_* at 0x146680 / 0x146E0C / 0x1471E8 / 0x146BF4)."""
    out, i = [], 0
    names = {0x81: "event", 0x82: "value", 0x83: "value83"}
    while i < len(b):
        t = b[i]
        if t in names and i + 3 <= len(b):
            out.append({names[t]: struct.unpack_from("<H", b, i + 1)[0]}); i += 3
        else:
            out.append({"byte": t}); i += 1
    return out


def md5_trailer(d):
    body, tail = d[:-16], d[-16:]
    return body, hashlib.md5(body).digest() == tail


def unseal(blob, keys=None, server_key=None):
    """Parse (and if key material is available, open) a rasp_evt_seal blob."""
    r = {"version": blob[0], "key_id": blob[1:3].hex(), "sealed_len": blob[3], "size": len(blob)}
    n = blob[3] - 48
    eph, tag, ct = blob[4:36], blob[36:52], blob[52:52 + n]
    r.update(eph_pub=eph.hex(), tag=tag.hex(), ciphertext=ct.hex(), padding=len(blob) - 52 - n)
    okm = None
    shared = None
    if keys:
        if keys.get("okm"):
            okm = bytes.fromhex(keys["okm"])
        elif keys.get("shared"):
            shared = bytes.fromhex(keys["shared"])
        elif keys.get("eph_private_le"):
            server_key = None
            from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
            k = X25519PrivateKey.from_private_bytes(bytes.fromhex(keys["eph_private_le"]))
            shared = k.exchange(X25519PublicKey.from_public_bytes(bytes.fromhex(SEAL_PUBKEY)))
    if server_key:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
        k = X25519PrivateKey.from_private_bytes(bytes.fromhex(server_key))
        shared = k.exchange(X25519PublicKey.from_public_bytes(eph))
    if shared is not None and okm is None:
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        from cryptography.hazmat.primitives import hashes
        okm = HKDF(hashes.SHA256(), 32, None, None).derive(shared)
    if okm is None:
        r["plaintext"] = None
        r["note"] = "needs the server X25519 private key (--server-key) or captured key material (--keys)"
        return r
    from Crypto.Cipher import AES   # 16-byte GCM nonce, not supported by cryptography's AESGCM
    c = AES.new(okm[:16], AES.MODE_GCM, nonce=okm[16:32])
    pt = c.decrypt_and_verify(ct, tag)
    r["okm"] = okm.hex()
    r["plaintext"] = pt.hex()
    r["event_tlv"] = tlv(pt)
    return r


def ips_registers(text):
    """Return the sealed blob from an .ips crash report (x0..x17, x19..x28, little endian)."""
    lines = text.splitlines()
    for start in range(len(lines)):
        try:
            j = json.loads("\n".join(lines[start:]))
            break
        except Exception:
            continue
    else:
        raise ValueError("no JSON body in crash report")
    threads = j.get("threads", [])
    th = next((t for t in threads if t.get("triggered")), threads[0] if threads else None)
    xs = [x["value"] if isinstance(x, dict) else x for x in th["threadState"]["x"]]
    regs = xs[:18] + xs[19:29]
    return b"".join(struct.pack("<Q", v & (2 ** 64 - 1)) for v in regs)


def parse_request(d):
    head, _, body = d.partition(b"\r\n\r\n")
    lines = head.decode().split("\r\n")
    hdr = dict(l.split(": ", 1) for l in lines[1:] if ": " in l)
    sig = hmac.new(bytes.fromhex(API_TOKEN), body, hashlib.sha256).hexdigest()
    r = {"request_line": lines[0], "headers": hdr, "body_len": len(body),
         "content_length_ok": int(hdr.get("Content-Length", -1)) == len(body),
         "signature_ok": hdr.get("Signature") == sig,
         "id_matches_incident": None, "incident": annotate(decode(body, "Incident"))}
    r["id_matches_incident"] = r["incident"].get("incident_id") == hdr.get("Id")
    return r


def detect(path, d):
    base = os.path.basename(path)
    if d.startswith(b"POST "): return "request"
    if base.endswith(".ips") or d.lstrip().startswith(b"{"): return "ips"
    if base.startswith("pb-") or base.endswith("queue_record.pb"): return "queue"
    if base.endswith(".dexp-queue.s"): return "state"
    if base.startswith(".iuid"): return "iuid"
    if base == "version": return "version"
    if (base.endswith("seal_out.bin") or (len(d) >= 52 and d[0] == 1 and d[1:3] == SEAL_KEY_ID)) and not base.endswith(".pb"):
        return "sealed"
    if base.endswith("uploader_state.pb"): return "state_raw"
    return "incident"


def run(path, d, kind, a):
    if kind == "request": return parse_request(d)
    if kind == "queue":
        body, ok = md5_trailer(d)
        r = decode(body, "QueueRecord"); r["md5_ok"] = ok
        if "incident" in r: annotate(r["incident"])
        return r
    if kind == "state":
        body, ok = md5_trailer(d)
        r = decode(body, "UploaderState"); r["md5_ok"] = ok; return r
    if kind == "state_raw": return decode(d, "UploaderState")
    if kind == "iuid":
        h = d[:16].hex(); u = "%s-%s-%s-%s-%s" % (h[:8], h[8:12], h[12:16], h[16:20], h[20:])
        return {"install_id": u, "time_utc": uuid_time(u), "extra_bytes": len(d) - 16}
    if kind == "version": return {"sdk_build": d.decode(errors="replace").strip()}
    if kind in ("sealed", "ips"):
        blob = ips_registers(d.decode(errors="replace")) if kind == "ips" else d
        keys = json.load(open(a.keys)) if a.keys else None
        if keys is None and kind == "sealed":
            guess = re.sub(r"seal_out\.bin$", "seal_keys.json", path)
            m = re.match(r"(.*?)(\d+)_seal_out\.bin$", path)
            if m:
                guess = "%s%03d_seal_keys.json" % (m.group(1), int(m.group(2)) + 1)
            if guess != path and os.path.exists(guess) and not a.no_auto_keys:
                keys = json.load(open(guess))
        return unseal(blob, keys, a.server_key)
    if kind == "tlv":
        return {"event_tlv": tlv(d)}
    return annotate(decode(d, "Incident"))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="*")
    ap.add_argument("--kind", choices=["request", "queue", "state", "iuid", "version", "sealed", "ips", "incident", "tlv"])
    ap.add_argument("--keys", help="seal_keys.json written by capture.py (okm / shared / eph_private_le)")
    ap.add_argument("--server-key", help="X25519 private key matching the sealing public key, hex")
    ap.add_argument("--no-auto-keys", action="store_true", help="do not pick up NNN_seal_keys.json next to a sealed blob")
    ap.add_argument("--hex", help="decode an event TLV hex string")
    a = ap.parse_args()
    if a.hex:
        print(json.dumps({"event_tlv": tlv(bytes.fromhex(a.hex))}, indent=1)); return
    for p in a.files:
        d = open(p, "rb").read()
        k = a.kind or detect(p, d)
        print("== %s (%s)" % (p, k))
        print(json.dumps(run(p, d, k, a), indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
