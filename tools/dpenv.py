"""Shared paths for all tools.

Environment variables (all optional):
  DP_BIN     path to the target ios_runtime Mach-O        (default: <repo>/target/ios_runtime)
  DP_APP     path to the host .app bundle                  (default: <repo>/target/App.app)
  DP_ROOTFS  Chomper iOS rootfs                            (default: <repo>/rootfs/ios)
  DP_WORK    scratch/output directory (logs, state, dumps) (default: <repo>/work)
"""
import os, sys

TOOLS = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(TOOLS)
DATA = os.path.join(REPO, "data")
BIN = os.environ.get("DP_BIN", os.path.join(REPO, "target", "ios_runtime"))
APP = os.environ.get("DP_APP", os.path.join(REPO, "target", "App.app"))
ROOTFS = os.environ.get("DP_ROOTFS", os.path.join(REPO, "rootfs", "ios"))
WORK = os.environ.get("DP_WORK", os.path.join(REPO, "work"))
os.makedirs(WORK, exist_ok=True)

def data(*p):  return os.path.join(DATA, *p)
def work(*p):  return os.path.join(WORK, *p)

for sub in ("decrypt", "emu", "bench", "whitebox", "ida", "netcfg"):
    d = os.path.join(TOOLS, sub)
    if d not in sys.path:
        sys.path.append(d)
