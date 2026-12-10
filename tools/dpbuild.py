"""Build-specific addresses and constants for every tool.

The values come from a build file written by tools/locate/locate.py. The file
for the analysed build (20261106-202612031342) is committed under data/build/
and is the default. Selection order:

  1. DP_BUILD=<path to build json>
  2. for_binary(path): the build file whose sha256 matches the binary, searched in
     $DP_WORK/build/<sha256>.json (written by tools/pipeline.py), data/build/*.json and
     $DP_WORK/build/*.json
  3. the committed default

All addresses are image-relative (image base 0, as in the Mach-O file).
"""
import glob, hashlib, json, os

TOOLS = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(TOOLS)
DEFAULT_ID = "20261106-202612031342"
DEFAULT = os.path.join(REPO, "data", "build", DEFAULT_ID + ".json")


def _int(v):
    return int(v, 16) if isinstance(v, str) else v


class Build:
    def __init__(self, path):
        self.path = path
        js = self.js = json.load(open(path))
        self.sha256 = js["build"]["sha256"]
        self.protector_build = js["build"].get("protector_build")
        self._sym = {k: _int(v) for k, v in js["symbols"].items()}
        self._data = {k: _int(v) for k, v in js["data"].items()}
        self.values = js["values"]
        self.nonce8 = bytes.fromhex(js["nonce8"])
        self.init_funcs = [_int(v) for v in js["init_funcs"]]
        self.interpose = {k: _int(v) for k, v in js["interpose"].items()}
        self.bound = {_int(k): v for k, v in js["bound"].items()}
        self.got_map = {_int(k): v for k, v in js["got_map"].items()}
        self.imports = {_int(k): v for k, v in js["imports"].items()}
        self.stubs = {_int(k): _int(v) for k, v in js["stubs"].items()}
        self.string_sites = js["string_sites"]
        self.keys = {k: bytes.fromhex(v) for k, v in js.get("keys", {}).items()}

    # ------------------------------------------------------------ lookups
    def sym(self, name):
        try:
            return self._sym[name]
        except KeyError:
            raise KeyError("symbol %r is not located in %s (re-run tools/locate/locate.py)" % (name, self.path))

    def has_sym(self, name):
        return name in self._sym

    def data(self, name):
        try:
            return self._data[name]
        except KeyError:
            raise KeyError("global %r is not located in %s" % (name, self.path))

    def has_data(self, name):
        return name in self._data

    def val(self, name):
        return self.values[name]

    def blob(self, role):
        a, n = self.js["blobs"][role]
        return _int(a), n

    def blobs(self):
        return {k: (_int(a), n) for k, (a, n) in self.js["blobs"].items()}

    def section(self, name):
        a, n = self.js["sections"][name]
        return _int(a), _int(n)

    def vsection(self, name):
        sg, a, n = self.js["vsections"][name]
        return sg, _int(a), _int(n)

    def segment(self, name):
        return tuple(_int(v) for v in self.js["segments"][name])

    def name_of(self, addr):
        for k, v in self._sym.items():
            if v == addr:
                return k
        return None

    def got_slot(self, symbol):
        s = symbol.lstrip("_")
        for a, n in list(self.got_map.items()) + list(self.bound.items()):
            if n.lstrip("_") == s:
                return a
        raise KeyError("no GOT slot for %r" % symbol)

    @property
    def text(self):
        return self.section("__TEXT,__text")

    @property
    def got(self):
        return self.section("__DATA,__got")

    @property
    def image_end(self):
        return max(_int(v[0]) + _int(v[1]) for v in self.js["segments"].values())

    def symbols(self):
        return dict(self._sym)


_cache = {}


def load(path=None):
    path = path or os.environ.get("DP_BUILD") or DEFAULT
    if path not in _cache:
        _cache[path] = Build(path)
    return _cache[path]


def sha256_of(binpath):
    from_fat = open(binpath, "rb").read()
    import sys
    sys.path.insert(0, os.path.join(TOOLS, "locate"))
    from macho import thin
    return hashlib.sha256(thin(from_fat) or from_fat).hexdigest()


def for_binary(binpath, required=True):
    """Build file that matches the given ios_runtime (by sha256)."""
    if os.environ.get("DP_BUILD"):
        return load(os.environ["DP_BUILD"])
    return for_sha256(sha256_of(binpath), binpath, required)


def for_sha256(h, binpath="<binary>", required=True):
    """Build file for a thin arm64 image with this sha256 (e.g. ida_nalt.retrieve_input_file_sha256())."""
    if os.environ.get("DP_BUILD"):
        return load(os.environ["DP_BUILD"])
    work = os.environ.get("DP_WORK", os.path.join(REPO, "work"))
    for p in [os.path.join(work, "build", h + ".json")] + sorted(glob.glob(os.path.join(REPO, "data", "build", "*.json"))) + \
            sorted(glob.glob(os.path.join(work, "build", "*.json"))):
        if p.endswith((".sigs.json", ".names.json")) or not os.path.exists(p):
            continue
        try:
            if json.load(open(p))["build"]["sha256"] == h:
                return load(p)
        except (KeyError, ValueError):
            continue
    if required:
        raise SystemExit("no build file for %s (sha256 %s): run tools/locate/locate.py %s -o %s"
                         % (binpath, h, binpath, os.path.join(work, "build", h + ".json")))
    return load()
