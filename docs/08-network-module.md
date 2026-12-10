# Network protection module

Present in the binary, disabled in this build (tags `0x18`/`0x19` absent,
no `support.txt`). Reversed from the original bytes and run end-to-end on the
Chomper bench with a crafted config, 26 scenarios
([`data/bench/results_network.md`](../data/bench/results_network.md)).

## Enable path

```mermaid
flowchart TB
    L["+[ckHZ7l5jOEM6SL3ZAN load] 0x60FFC"] --> R["dp_load_runtime_config<br/>(re-parses __content11)"]
    R --> Q{"tag 0x18 or 0x19 seen?<br/>BBF978 | BBF998"}
    Q -- no --> OFF(["module off"])
    Q -- yes --> TI["rasp_telemetry_init"]
    TI --> SUP{"Frameworks/ios_runtime.framework/<br/>support.txt present?"}
    SUP -- no --> EXC(["ObjC exception in +load<br/>no hooks"])
    SUP -- yes --> CT["load signed CT log list<br/>(secp256k1-verified)"]
    CT --> H["install hooks"]
    H --> H1["fishhook nw_endpoint_create_host → 0x5E594"]
    H --> H2["fishhook send() → rasp_hook_send 0x5DB9C (tag 0x11)"]
    H --> H3["fishhook write() → rasp_hook_write 0x5A718 (tag 0x22)"]
    H --> H4["NSURLSessionTask resume ⇄ resume_dxp"]
    H --> H5["WKWebView loadRequest: · auth challenge"]
    H --> H6["NSURLConnection send/start"]
```

`rasp_hook_send` lets `flags == 31337` (`0x7A69`) through unchecked; this is the
module's own probe traffic.

## TLV layout

Tag `0x18`, policy A (Certificate Transparency probe), cfg `0xBBF950`:

| Off | Type | Meaning |
|---|---|---|
| +0 | u8 | mode: 1 = report only, 2 = enforce |
| +1 | u8 | probe_all (probe every host, ignore the list) |
| +2 | u32 | reserved |
| +6 | s32 | reserved |
| +10 | u64 | min_sct: valid SCTs required on the leaf |
| +18 | u16 | n_hosts |
| +20 | n × `{u8 flags; host\0}` | flags bit0 = subdomain match |

Tag `0x19`, policy B (pinning), cfg `0xBBF980`:

| Off | Type | Meaning |
|---|---|---|
| +0 | u8 | mode (same semantics) |
| +1 | u8 | probe_all |
| +2 | u32 | reserved |
| +6 | s32 | reserved |
| +10 | u16 | n entries |
| +12 | entries | `{u8 flags; host\0; u16 n_pins, pin\0…; u16 n_anchors, resource\0…; expiry\0}` |

* pins: `base64(SHA-256(SubjectPublicKeyInfo))` of any cert in the served chain, valid until `expiry` (decimal unix time)
* anchors: bundled CA files; chain verified with mbedTLS
* no pins and no anchors → Apple system trust (SecTrust), only with `probe_all = 1`

## Decision flow

```mermaid
flowchart TB
    C["connection to host"] --> M{"host on list<br/>or probe_all?"}
    M -- no --> ALLOW(["allow, no probe"])
    M -- yes --> DNS["getaddrinfo + worker thread(s)"]
    DNS -->|"-1 (DNS fail)"| REP1["report"] --> ALLOW
    DNS --> TLS["own mbedTLS handshake<br/>(CONNECT via system proxy if set)<br/>collect chain, abort with user_canceled"]
    TLS --> A{"policy A:<br/>≥ min_sct valid SCTs<br/>from known CT logs?"}
    TLS --> B{"policy B:<br/>pin match → anchors → SecTrust"}
    A -- yes --> OK(["pass"])
    B -- yes --> OK
    A -- no --> F["telemetry evt 20 (A)"]
    B -- no --> F2["telemetry evt 19 (B)"]
    F --> MODE{"mode == 2?"}
    F2 --> MODE
    MODE -- "1 (report)" --> ALLOW
    MODE -- "2 (enforce)" --> DENY(["deny: nw_endpoint nil · send/write −1 ·<br/>NSURLSession cancel · loadRequest nil"])
```

Notes:

* Policy A does not check chain trust, only SCT presence and validity (RFC 6962:
  precert TBS rebuilt without CT extensions, issuer key hash, timestamp not in
  the future, ECDSA-SHA256 with the log key).
* No threat flags, no wipe, no block screen: network failures only produce telemetry.
* VPN check (`rasp_check_vpn_proxy`): substrings `__SCOPED__`, `tap`, `tun`,
  `ipsec`, `ppp` in the scoped proxy keys; only runs when a system proxy is set
  and never changes the verdict.
* Latent crash: CT list missing + leaf carrying SCTs ⇒ NULL dereference in
  the log lookup (`0x180974`).

## Bench results (enforce unless noted)

| Scenario | Verdict |
|---|---|
| listed host, valid SCT(s) | allowed |
| host not on list | allowed, no probe |
| leaf without SCTs / bad SCT signature / unknown log / < min_sct | denied, evt 20 |
| connection refused | denied, evt 20 |
| probe_all on unlisted host | denied, evt 20 |
| report-only, no SCTs | allowed, evt 20 reaction 1 |
| DNS failure | allowed, evt 20 |
| system proxy set | CONNECT through proxy, allowed |
| proxy + utun/ipsec | VPN detected, still allowed |
| `send()` with a real ClientHello (SNI) | `send` returns −1 |
| leaf / CA pin match | allowed |
| pin mismatch | denied, evt 19 |
| report-only, pin mismatch | allowed, evt 19 reaction 1 |
| pins expired | allowed, no probe |
| system trust pass / fail | allowed / denied |
| policy A + B | allowed |

Builder: [`tools/netcfg/make_cfg.py`](../tools/netcfg/make_cfg.py) ·
fakes (in-process TLS server, CT logs, SCTs, SecTrust, proxy):
[`tools/bench/netfakes.py`](../tools/bench/netfakes.py),
[`tools/bench/ctfake.py`](../tools/bench/ctfake.py).
