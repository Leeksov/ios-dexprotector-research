# Network protection module

Present in the binary, disabled in this build (tags `0x18`/`0x19` absent,
no `support.txt`). Reversed from the original bytes and run end-to-end on the
Chomper bench with a crafted config, 52 scenarios covering every hooked entry
point ([`data/bench/results_network.md`](../data/bench/results_network.md)).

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
    H --> H4["NSURLSessionTask resume ⇄ resume_dxp 0x5FF78"]
    L2["+[m2ldvCdrE5YiA1RV9aH2LXr load] 0x62F6C"] --> H5["WKWebView loadRequest: ⇄ 0x617CC<br/>class_addMethod auth handler 0x62250<br/>on CAPWebViewDelegationHandler"]
    L3["+[lR4RIvpUMpy5TaVsbOoglz10xfUpJE load] 0x65954"] --> H6["NSURLConnection send async/sync 0x632F0 / 0x63E88<br/>start 0x64C64"]
```

The two other `+load` methods re-parse the config themselves and install their
swizzles when tag `0x18` or `0x19` is present; they do not depend on
`support.txt`. `+[ckHZ… load]` installs the `resume` swizzle and the fishhook
rebinds when `support.txt` is present but fails verification
(`net_support_policy_load` returns 8 on the bench and the hooks are still
installed). The `send()` rebind needs tag `0x11`, the `write()` rebind tag
`0x22`.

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
    M -- yes --> DNS["getaddrinfo + worker thread(s)<br/>1 address, or up to 32 with tag 0x28"]
    DNS -->|"-1 (DNS fail)"| REP1["report"] --> ALLOW
    DNS --> TLS["own mbedTLS handshake<br/>(CONNECT via system proxy if set,<br/>cipher table chosen by tag 0x29)<br/>collect chain, abort with user_canceled"]
    TLS --> A{"policy A:<br/>≥ min_sct valid SCTs<br/>from known CT logs?"}
    TLS --> B{"policy B:<br/>pin match → anchors → SecTrust"}
    A -- yes --> OK(["pass"])
    B -- yes --> OK
    A -- no --> F["telemetry evt 20 (A)"]
    B -- no --> F2["telemetry evt 19 (B)"]
    F --> MODE{"mode == 2?"}
    F2 --> MODE
    MODE -- "1 (report)" --> ALLOW
    MODE -- "2 (enforce)" --> DENY(["deny: nw_endpoint nil · send/write −1 ·<br/>task/connection cancel · loadRequest nil ·<br/>auth disposition 2 · sendSync nil"])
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

## ObjC entry points

| Hook | Original IMP kept in | Request data read | Allow | Deny (enforce) |
|---|---|---|---|---|
| `-[NSURLSessionTask resume]` → `resume_dxp` | `qword_1BCEA0` | `originalRequest.URL` host, scheme, port | original `resume` | `[task cancel]` |
| `-[WKWebView loadRequest:]` → `…loadRequestDXP:` | `qword_1BCEA8` | `request.URL` | original IMP, returns the navigation | returns `nil` |
| `webView:didReceiveAuthenticationChallenge:completionHandler:` (added to `CAPWebViewDelegationHandler`) | none | `challenge.protectionSpace` host, protocol, port | handler(1) `PerformDefaultHandling` | handler(2) `CancelAuthenticationChallenge` |
| `+[NSURLConnection sendAsynchronousRequest:queue:completionHandler:]` | exchanged into `+[lR4R… dxp_…]` | `request.URL` | original via `[lR4R… dxp_sendAsynchronousRequest:…]` | nothing; completion handler never runs |
| `+[NSURLConnection sendSynchronousRequest:returningResponse:error:]` | exchanged into `+[lR4R… dxp_…]` | `request.URL` | original via `[lR4R… dxp_sendSynchronousRequest:…]` | returns `nil`, `*error` = `NSError` code −999 |
| `-[NSURLConnection start]` → `dxp_start` | `qword_1BCEB0` | `originalRequest.URL` | original `start` | `[connection cancel]` |

```mermaid
sequenceDiagram
    participant App
    participant Hook as swizzled method
    participant Q as dispatch_async (global queue)
    participant P as policy A / B check
    participant Orig as original IMP
    App->>Hook: resume / start / loadRequest: / send…
    alt resume or auth challenge
        Hook->>Q: block (0x60128 / 0x62460)
        Q->>P: host, port string
    else loadRequest:, NSURLConnection
        Hook->>P: host, port string (caller thread)
    end
    alt pass, or report-only, or gate not matched
        P-->>Orig: call original
    else fail and mode 2
        P-->>App: cancel / nil / disposition 2 / no call
    end
```

Gates and quirks found on the bench:

* Gate: the port string (`[URL.port stringValue]`, or `"https"` when the URL has
  no port) and the scheme are compared with `"https"` (`strncmp`, 5 bytes,
  `sub_136C94`). Any explicit port, including `:443`, and any non-`https`
  scheme skip both policies and call the original. The WebView auth handler has
  no gate and passes the numeric port (`"443"`) to the probe.
* `resume_dxp` and the auth handler run the check asynchronously on a global
  queue; `loadRequest:` and the `NSURLConnection` hooks block the calling thread
  for the whole probe.
* The original `loadRequest:` IMP is called with selector `init` instead of
  `loadRequest:`.
* The `NSURLConnection` class-method originals are reached through the
  `lR4R…` class, so the original runs with `self` = `lR4R…`, not
  `NSURLConnection`.
* `sendSynchronousRequest:…` on deny writes the `NSError` through the `error`
  pointer without a NULL check: a caller passing `error:NULL` crashes
  (`0x64870`, `STR X0, [X19]`).
* Policy A is checked first. A host that fails policy A is not checked against
  policy B; a host that passes A (or is not listed) is then checked against B.

## Tags 0x28 and 0x29

Both are present in the shipped config (`0x28` = 0, `0x29` = 1).

* `0x28` (`BBF9E8`, `sub_52960` `0x52FC4`): number of resolved addresses
  probed. 0 = only the first `getaddrinfo` result. 1 = up to 32 addresses, one
  worker thread per address, started one after another until a worker reports
  success; the verdict is pass if any address passed. One telemetry event is
  sent per connection, not per address.
* `0x29` (`BBF9E9`, `rasp_mbedtls_client` `0x6CB34`): cipher-suite table of the
  probe ClientHello. 1 = table at `0x1A2670` (DHE-RSA, DHE-PSK, ECDHE-PSK,
  DHE-DSS, ECDHE, TLS 1.3); 0 = table at `0x1A26AA` (ECDHE and TLS 1.3 only).
  The length is fixed at 30 bytes, so 15 suites are offered either way (with
  `0x29` = 1 the first 15 of a 29-entry table). Proxy discovery, the CONNECT
  request and the VPN check are identical for both values; the earlier "proxy
  handling" label was wrong.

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
| `resume` valid SCT / no SCT / report-only | original `resume` / `cancel`, evt 20 / original, evt 20 reaction 1 |
| `resume` with URL port `:443` or `http://` | original `resume`, no probe (gate) |
| `loadRequest:` valid SCT / no SCT / report-only | navigation returned / `nil`, evt 20 / navigation, evt 20 reaction 1 |
| WebView auth challenge pin match / mismatch / report-only | disposition 1 / disposition 2, evt 19 / disposition 1, evt 19 reaction 1 |
| `NSURLConnection` async valid SCT / no SCT | original called / nothing called, evt 20 |
| `NSURLConnection` sync valid SCT / no SCT | data returned / `nil` + error −999, evt 20 |
| `NSURLConnection` sync no SCT, `error:NULL` | crash at `0x64870` |
| `NSURLConnection start` pin match / mismatch / report-only | original / `cancel`, evt 19 / original, evt 19 reaction 1 |
| tag `0x28` = 0, first of 2 addresses refused | 1 address probed, denied, evt 20 |
| tag `0x28` = 1, first of 2 addresses refused | 2 addresses probed, allowed |
| tag `0x28` = 1, 3 addresses without SCTs | 3 addresses probed, denied, one evt 20 |
| tag `0x29` = 1 / 0 (with and without proxy) | ClientHello offers DHE/PSK list / ECDHE-only list; proxy path unchanged |

Builder: [`tools/netcfg/make_cfg.py`](../tools/netcfg/make_cfg.py) ·
fakes (in-process TLS server, CT logs, SCTs, SecTrust, proxy, multi-address DNS):
[`tools/bench/netfakes.py`](../tools/bench/netfakes.py),
[`tools/bench/ctfake.py`](../tools/bench/ctfake.py) ·
URL-loading classes, WKWebView, Capacitor delegate, challenges, blocks:
[`tools/bench/netobjc.py`](../tools/bench/netobjc.py).
