import sys, json, io, contextlib
sys.argv=['x']
import bench
v = [int(x) for x in sys.argv_ if False] if False else None
vals = [int(x) for x in sys.stdin.read().split()]
b = bench.Bench("clean_ios16")
names = ["security.mac.amfi.developer_mode_status","security.mac.amfi.developer_mode_resolved","security.mac.amfi.launch_env_logging","security.mac.amfi.launch_constraints_enforced"]
for n, x in zip(names, vals): b.env.name2oid[n] = [9, 106, x]
with contextlib.redirect_stdout(io.StringIO()):
    b.boot()
print(vals, b.det_calls.get("JB-12"))
