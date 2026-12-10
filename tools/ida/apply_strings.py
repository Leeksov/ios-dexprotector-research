import os, sys
try: _TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
except NameError: _TOOLS = os.environ["DP_TOOLS"]   # when exec()'d inside IDA, set DP_TOOLS=<repo>/tools
sys.path.insert(0, _TOOLS); sys.path.insert(0, os.path.join(_TOOLS, "ida"))
import dpenv, dpbuild
import ast, idc, ida_bytes, ida_name, ida_nalt, json
_h = ida_nalt.retrieve_input_file_sha256()
BI = dpbuild.for_sha256(_h.hex() if isinstance(_h, bytes) else str(_h).lower(), required=False)
STRINGS = os.environ.get("DP_STRINGS", dpenv.data("maps", "strings.tsv"))   # strings.tsv of this build
n = 0; blobs = {}
for line in open(STRINGS).read().splitlines()[1:]:
    cs, fn, blob, pt = line.split("\t", 3)
    try: s = ast.literal_eval(pt)
    except Exception: s = pt
    if isinstance(s, bytes): s = s.decode("latin1")
    c = idc.get_cmt(int(cs, 16), 0) or ""
    tag = 'str: "%s"' % s
    if tag not in c:
        idc.set_cmt(int(cs, 16), (c + " | " if c else "") + tag, 0); n += 1
    if blob.startswith("0x"):
        blobs[int(blob, 16)] = s
for b, s in blobs.items():
    idc.set_cmt(b, 'enc str: "%s"' % s, 1)
SD = BI.sym("dp_string_decrypt")
ida_name.set_name(SD, "dp_string_decrypt", ida_name.SN_NOWARN | ida_name.SN_FORCE)
idc.set_cmt(SD, "String decryptor (ARX keystream). NOT a decoy: at runtime the bootstrap replaces the __content2 pool (incl. key table @%#X) with decrypted __content1 (AES-128-CTR). Plaintexts are commented at every call site." % BI.data("string_keytab"), 0)
json.dump({"callsite_comments": n, "blob_comments": len(blobs)}, open(dpenv.work("apply_strings.json"), "w"))
