"""Fake Certificate Transparency material: CT logs, log list (DexProtector ASN.1 format), certs with embedded SCTs."""
import os, struct, hashlib, datetime, time
from cryptography import x509
from cryptography.x509.oid import NameOID, ObjectIdentifier
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

HERE = os.path.dirname(os.path.abspath(__file__))
SCT_OID = ObjectIdentifier("1.3.6.1.4.1.11129.2.4.2")
_logs = {}


def der_len(n):
    if n < 0x80: return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big"); return bytes([0x80 | len(b)]) + b


def tlv(tag, body): return bytes([tag]) + der_len(len(body)) + body
def der_int(v):
    b = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=False)
    if b[0] & 0x80: b = b"\0" + b
    return tlv(2, b)


def log(name):
    """Deterministic-per-run CT log key pair."""
    if name not in _logs:
        k = ec.generate_private_key(ec.SECP256R1())
        spki = k.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        _logs[name] = {"key": k, "spki": spki, "id": hashlib.sha256(spki).digest(), "name": name}
    return _logs[name]


def loglist_der(names):
    """SEQUENCE { OCTET STRING version, OCTET STRING timestamp, SEQUENCE OF SEQUENCE {
         OID keytype, OCTET STRING description, OCTET STRING SPKI DER, OCTET STRING log_id,
         INTEGER state, INTEGER start, INTEGER end, INTEGER mmd } }   (layout recovered from sub_180C64)"""
    ents = b""
    for n in names:
        L = log(n)
        ents += tlv(0x30, tlv(6, bytes.fromhex("2a8648ce3d0201")) + tlv(4, n.encode()) + tlv(4, L["spki"]) + tlv(4, L["id"])
                    + der_int(1) + der_int(1500000000000) + der_int(4102444800000) + der_int(86400))
    return tlv(0x30, tlv(4, b"1") + tlv(4, struct.pack(">Q", int(time.time()))) + tlv(0x30, ents))


def make_sct(logname, tbs, issuer_spki, ts_ms=None, signer=None):
    L = log(logname)
    ts = ts_ms if ts_ms is not None else int(time.time() * 1000) - 3600 * 1000
    ikh = hashlib.sha256(issuer_spki).digest()
    data = bytes([0, 0]) + struct.pack(">Q", ts) + struct.pack(">H", 1) + ikh + len(tbs).to_bytes(3, "big") + tbs + b"\0\0"
    key = (signer or L)["key"]
    sig = key.sign(data, ec.ECDSA(hashes.SHA256()))
    return bytes([0]) + L["id"] + struct.pack(">Q", ts) + b"\0\0" + bytes([4, 3]) + struct.pack(">H", len(sig)) + sig


def sct_list(scts):
    body = b"".join(struct.pack(">H", len(s)) + s for s in scts)
    return struct.pack(">H", len(body)) + body


def issue(host, cakey, caname, ca_spki, sct_specs, outdir, tagn):
    """sct_specs: list of dicts {log, bad_sig?, future?}. Returns (chain_pem_path, key_path, leaf_der)."""
    now = datetime.datetime(2025, 1, 1)
    key = ec.generate_private_key(ec.SECP256R1())
    def builder():
        return (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]))
                .issuer_name(caname).public_key(key.public_key()).serial_number(0x1234567)
                .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3000))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), False))
    pre = builder().sign(cakey, hashes.SHA256())
    tbs = pre.tbs_certificate_bytes
    scts = []
    for s in sct_specs:
        signer = log("rogue-signer") if s.get("bad_sig") else None
        ts = int(time.time() * 1000) + 86400000 * 30 if s.get("future") else None
        scts.append(make_sct(s["log"], tbs, ca_spki, ts, signer))
    b = builder()
    if scts:
        b = b.add_extension(x509.UnrecognizedExtension(SCT_OID, tlv(4, sct_list(scts))), False)
    leaf = b.sign(cakey, hashes.SHA256())
    return leaf, key
