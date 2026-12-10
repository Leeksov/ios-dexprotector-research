#!/usr/bin/env python3
"""Documentation checks run before every push.

  mermaid  every ```mermaid block parses (mermaid-cli renders it to SVG)
  links    every relative Markdown link points to an existing file, and every
           #anchor to an existing heading
  style    no emoji, no em dashes, no Cyrillic, no references to "agents" and no
           local paths (/Users/..., /private/tmp, /home/...); file names are checked for
           "agent" too. /Users/tester/ is the bench's fake home directory and is allowed.

    python3 tools/checks/check_docs.py [--repo DIR] [--mmdc PATH] [--skip mermaid]

mermaid-cli is taken from --mmdc, $MMDC, `mmdc` on PATH, or `npx -y @mermaid-js/mermaid-cli`
(in that order). The style check covers Markdown files and the text files under tools/;
legacy/ is scanned for links only. Exit status is the number of failing checks.
"""
import argparse, os, re, shutil, subprocess, sys, tempfile, unicodedata

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TEXT_EXT = (".md", ".py", ".js", ".sh", ".proto", ".txt", ".json", ".tsv")
SKIP_DIRS = {".git", "work", "__pycache__", "node_modules", ".venv", "venv", "target", "rootfs"}
STYLE_SKIP_DIRS = {"legacy", "decrypted", "telemetry", "certs", "cache"}
STYLE_SKIP_FILES = {"tools/checks/check_docs.py"}

EMOJI = re.compile("[\U0001F000-\U0001FAFF☀-➿️⭐⭕✅❌]")
EMDASH = re.compile("—")
CYRILLIC = re.compile("[Ѐ-ӿ]")
AGENT = re.compile(r"\bagent[A-Z0-9]\b|\bagents?\b", re.I)
LOCALPATH = re.compile(r"/Users/(?!tester/)[A-Za-z]|/private/tmp|/home/[a-z]|scratchpad|[A-Z]:\\\\Users")
LINK = re.compile(r"(?<!\!)\[[^\]]*\]\(([^)\s]+)\)|\!\[[^\]]*\]\(([^)\s]+)\)")


def walk(root, exts, skip_dirs=SKIP_DIRS):
    for d, ds, fs in os.walk(root):
        ds[:] = sorted(x for x in ds if x not in skip_dirs)
        for f in sorted(fs):
            if f.endswith(exts):
                yield os.path.join(d, f)


def rel(p, repo):
    return os.path.relpath(p, repo)


# ------------------------------------------------------------------ mermaid
def find_mmdc(arg):
    for c in (arg, os.environ.get("MMDC"), shutil.which("mmdc")):
        if c and os.path.exists(c):
            return [c]
    if shutil.which("npx"):
        return ["npx", "-y", "@mermaid-js/mermaid-cli"]
    return None


def mermaid_blocks(path):
    blocks = []; cur = None; start = 0
    for n, line in enumerate(open(path, encoding="utf-8"), 1):
        s = line.strip()
        if cur is None and s.startswith("```mermaid"):
            cur = []; start = n
        elif cur is not None and s.startswith("```"):
            blocks.append((start, "".join(cur))); cur = None
        elif cur is not None:
            cur.append(line)
    return blocks


def check_mermaid(repo, mmdc):
    errs = []
    cmd = find_mmdc(mmdc)
    if not cmd:
        return ["mermaid: mermaid-cli not found (pass --mmdc or set MMDC)"]
    n = 0
    with tempfile.TemporaryDirectory() as td:
        cfg = os.path.join(td, "puppeteer.json")
        open(cfg, "w").write('{"args": ["--no-sandbox"]}')
        for p in walk(repo, (".md",)):
            for line, src in mermaid_blocks(p):
                n += 1
                i = os.path.join(td, "in.mmd"); o = os.path.join(td, "out.svg")
                open(i, "w", encoding="utf-8").write(src)
                r = subprocess.run(cmd + ["-q", "-p", cfg, "-i", i, "-o", o], capture_output=True, text=True)
                if r.returncode != 0 or not os.path.exists(o):
                    msg = (r.stderr or r.stdout).strip().splitlines()
                    msg = next((m for m in msg if "rror" in m), msg[0] if msg else "failed")
                    errs.append("%s:%d: mermaid: %s" % (rel(p, repo), line, msg[:200]))
                elif os.path.exists(o):
                    os.remove(o)
    print("mermaid: %d blocks, %d errors" % (n, len(errs)))
    return errs


# ------------------------------------------------------------------ links
def slug(h):
    h = re.sub(r"[`*_]", "", h.strip().lower())
    h = "".join(c for c in h if c.isalnum() or c in " -" or unicodedata.category(c).startswith("L"))
    return h.replace(" ", "-")


def anchors(path, cache={}):
    if path not in cache:
        seen = {}; out = set(); fence = False
        for line in open(path, encoding="utf-8"):
            if line.lstrip().startswith("```"):
                fence = not fence
            if fence:
                continue
            m = re.match(r"#+\s+(.*)", line)
            if m:
                s = slug(m.group(1)); k = seen.get(s, 0); seen[s] = k + 1
                out.add(s if k == 0 else "%s-%d" % (s, k))
        cache[path] = out
    return cache[path]


def check_links(repo):
    errs = []; n = 0
    for p in walk(repo, (".md",)):
        fence = False
        for ln, line in enumerate(open(p, encoding="utf-8"), 1):
            if line.lstrip().startswith("```"):
                fence = not fence
            if fence:
                continue
            for m in LINK.finditer(re.sub(r"`[^`]*`", "", line)):
                url = m.group(1) or m.group(2)
                if re.match(r"[a-z]+:", url) or url.startswith("//"):
                    continue
                n += 1
                target, _, frag = url.partition("#")
                tp = os.path.normpath(os.path.join(os.path.dirname(p), target)) if target else p
                if not os.path.exists(tp):
                    errs.append("%s:%d: link: missing %s" % (rel(p, repo), ln, url)); continue
                if frag and tp.endswith(".md") and frag not in anchors(tp):
                    errs.append("%s:%d: link: no heading #%s in %s" % (rel(p, repo), ln, frag, rel(tp, repo)))
    print("links: %d relative links, %d errors" % (n, len(errs)))
    return errs


# ------------------------------------------------------------------ style
def check_style(repo):
    errs = []; nf = 0
    for p in walk(repo, TEXT_EXT, SKIP_DIRS | STYLE_SKIP_DIRS):
        r = rel(p, repo)
        if r in STYLE_SKIP_FILES or (not r.endswith(".md") and not r.startswith("tools" + os.sep)):
            continue
        nf += 1
        try:
            lines = open(p, encoding="utf-8").read().splitlines()
        except UnicodeDecodeError:
            continue
        for ln, line in enumerate(lines, 1):
            for name, rx in (("emoji", EMOJI), ("em dash", EMDASH), ("Cyrillic", CYRILLIC),
                             ("agent reference", AGENT), ("local path", LOCALPATH)):
                m = rx.search(line)
                if m:
                    errs.append("%s:%d: style: %s %r" % (r, ln, name, line[max(0, m.start() - 20):m.end() + 20]))
    for d, ds, fs in os.walk(repo):
        ds[:] = [x for x in ds if x not in SKIP_DIRS]
        for f in ds + fs:
            if AGENT.search(re.sub(r"[_.\-]", " ", f)) or re.search(r"agent[A-Z0-9]", f):
                errs.append("%s: style: agent reference in file name" % rel(os.path.join(d, f), repo))
    print("style: %d files, %d errors" % (nf, len(errs)))
    return errs


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", default=REPO)
    ap.add_argument("--mmdc", help="path to mermaid-cli (mmdc)")
    ap.add_argument("--skip", action="append", default=[], choices=["mermaid", "links", "style"])
    a = ap.parse_args()
    failed = 0
    for name, fn in (("mermaid", lambda: check_mermaid(a.repo, a.mmdc)), ("links", lambda: check_links(a.repo)),
                     ("style", lambda: check_style(a.repo))):
        if name in a.skip:
            continue
        errs = fn()
        for e in errs:
            print("  " + e)
        failed += bool(errs)
    print("FAIL" if failed else "OK")
    sys.exit(failed)


if __name__ == "__main__":
    main()
