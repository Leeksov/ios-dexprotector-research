# Network module bench results

Run with `bash tools/bench/runnet.sh` (or `python3 tools/bench/bench.py --scenario <name> --ticks-slow 0 --ticks-fast 0`).
Enforce mode (2) unless the setup says REPORT-ONLY (mode 1).

## Fishhook paths and policies

| scenario | setup | fishhook calls | probe | CT (find/verify) | SecTrust | proxy/VPN | report (evt, reaction) | verdict |
|---|---|---|---|---|---|---|---|---|
| netA_ct_ok | NET-A1 policy A enforce: listed host, leaf with valid SCT (logA), min_sct=1 | 1 | 1 pass | hit / 0x0 | - | - | - | nw_endpoint_create_host ALLOW |
| netA_unlisted | NET-A2 policy A enforce: host NOT on list (evil.example.com) -> no probe | 1 | - | - / - | - | - | - | nw_endpoint_create_host ALLOW |
| netA_nosct | NET-A3 policy A enforce: leaf without SCTs (MITM-style cert) | 1 | 0 fail | - / - | - | - | evt20 r=2 | nw_endpoint_create_host DENY |
| netA_badsig | NET-A4 policy A enforce: SCT signature invalid | 1 | 0 fail | hit / 0xffffb200 | - | - | evt20 r=2 | nw_endpoint_create_host DENY |
| netA_unknownlog | NET-A5 policy A enforce: SCT from a log not in the CT log list | 1 | 0 fail | miss / - | - | - | evt20 r=2 | nw_endpoint_create_host DENY |
| netA_toofew | NET-A6 policy A enforce: 1 valid SCT but min_sct=2 | 1 | 0 fail | hit / 0x0 | - | - | evt20 r=2 | nw_endpoint_create_host DENY |
| netA_two | NET-A7 policy A enforce: 2 valid SCTs (logA+logB), min_sct=2 | 1 | 1 pass | hit,hit / 0x0,0x0 | - | - | - | nw_endpoint_create_host ALLOW |
| netA_nosct_report | NET-A8 policy A REPORT-ONLY (mode 1): leaf without SCTs | 1 | 0 fail | - / - | - | - | evt20 r=1 | nw_endpoint_create_host ALLOW |
| netA_nolist | NET-A9 policy A enforce: no CT log list installed (support.txt unsigned), valid SCT | 1 | 0 fail | - / - | - | - | evt20 r=2 | nw_endpoint_create_host DENY (crash: EmulatorCrashed('Unknown reason at ios_runtime!0x180a84')) |
| netA_dnsfail | NET-A10 policy A enforce: DNS failure for listed host | 1 | -1 dns | - / - | - | - | evt20 r=2 | nw_endpoint_create_host ALLOW |
| netA_refused | NET-A11 policy A enforce: TCP connect refused | 1 | 0 fail | - / - | - | - | evt20 r=2 | nw_endpoint_create_host DENY |
| netA_probeall | NET-A12 policy A enforce, probe_all=1: unlisted host is probed too (no SCT) | 1 | 0 fail | - / - | - | - | evt20 r=2 | nw_endpoint_create_host DENY |
| netA_proxy | NET-A13 policy A enforce: system HTTP proxy set (10.9.9.9:8888), valid SCT upstream | 1 | 1 pass | hit / 0x0 | - | CONNECT via proxy; vpn=0x0 | - | nw_endpoint_create_host ALLOW |
| netA_vpn | NET-A14 policy A enforce: VPN interfaces in __SCOPED__ (utun2, ipsec0), valid SCT | 1 | 1 pass | hit / 0x0 | - | - | - | nw_endpoint_create_host ALLOW |
| netA_proxy_vpn | NET-A16 policy A enforce: system proxy set AND VPN interfaces (utun2/ipsec0) in __SCOPED__, valid SCT | 1 | 1 pass | hit / 0x0 | - | CONNECT via proxy; vpn=0x1 | - | nw_endpoint_create_host ALLOW |
| netA_write | NET-A15 policy A enforce via hooked send() (tag 0x11): TLS ClientHello SNI=api.revolut.com, no SCT | 2 | 0 fail | - / - | - | - | evt20 r=2 | send DENY |
| net_hooks | NET-H hooks: tags 0x18+0x19 with 0x11 (write) and 0x22 (send) enabled; fishhook callback fired on CFNetwork/libnetwork | 4 | - | - / - | - | - | - | - |
| netB_pin_ok | NET-B1 policy B enforce: leaf SPKI pin matches | 1 | 1 pass | - / - | - | - | - | nw_endpoint_create_host ALLOW |
| netB_capin_ok | NET-B2 policy B enforce: CA SPKI pin matches (intermediate/root pinning) | 1 | 1 pass | - / - | - | - | - | nw_endpoint_create_host ALLOW |
| netB_pin_bad | NET-B3 policy B enforce: pin mismatch | 1 | 0 fail | - / - | - | - | evt19 r=2 | nw_endpoint_create_host DENY |
| netB_pin_bad_report | NET-B4 policy B REPORT-ONLY (mode 1): pin mismatch | 1 | 0 fail | - / - | - | - | evt19 r=1 | nw_endpoint_create_host ALLOW |
| netB_expired | NET-B5 policy B enforce: pins expired (expiry in the past), no anchors -> pin set dropped | 1 | - | - / - | - | - | - | nw_endpoint_create_host ALLOW |
| netB_systrust_ok | NET-B6 policy B enforce, probe_all=1, no pins: system trust (SecTrustEvaluateWithError=true) | 1 | 1 pass | - / - | True | - | - | nw_endpoint_create_host ALLOW |
| netB_systrust_bad | NET-B7 policy B enforce, probe_all=1, no pins: system trust fails (MITM CA not trusted) | 1 | 0 fail | - / - | False | - | evt19 r=2 | nw_endpoint_create_host DENY |
| netB_unlisted | NET-B8 policy B enforce: host not on list, probe_all=0 | 1 | - | - / - | - | - | - | nw_endpoint_create_host ALLOW |
| netAB_ok | NET-AB policy A+B enforce: valid SCT and matching pin | 1 | 1 pass,1 pass | hit / 0x0 | - | - | - | nw_endpoint_create_host ALLOW |

## ObjC entry points and config tags

Hooks installed after `+load` in every `netO_*` run (tag `0x18` or `0x19` present, CT list unsigned):

| Selector | IMP after `+load` | Original IMP slot |
|---|---|---|
| `-[NSURLSessionTask resume]` | `ios_runtime+0x5FF78` (`resume_dxp`) | `qword_1BCEA0` = bench recorder |
| `-[WKWebView loadRequest:]` | `ios_runtime+0x617CC` | `qword_1BCEA8` = bench recorder |
| `-[CAPWebViewDelegationHandler webView:didReceiveAuthenticationChallenge:completionHandler:]` | `ios_runtime+0x62250` (added) | - |
| `+[NSURLConnection sendAsynchronousRequest:queue:completionHandler:]` | `ios_runtime+0x632F0` | exchanged into `+[lR4R… dxp_…]` |
| `+[NSURLConnection sendSynchronousRequest:returningResponse:error:]` | `ios_runtime+0x63E88` | exchanged into `+[lR4R… dxp_…]` |
| `-[NSURLConnection start]` | `ios_runtime+0x64C64` (`dxp_start`) | `qword_1BCEB0` = bench recorder |

Columns: gates = `strncmp` of the port string and the scheme against `"https"` inside the hook
(a mismatch skips the check); probe(s) = `sub_52960` result; reaction 1 = report-only, 2 = enforce.
`netO_conn_sync_deny` also returns `NSError` code −999 through the error pointer.

| scenario | setup | entry point | gates (strncmp) | probe(s) | connects | path / probe ClientHello | report (evt, reaction) | calls seen | verdict |
|---|---|---|---|---|---|---|---|---|---|
| netO_resume_ok | NET-O1 -[NSURLSessionTask resume] (resume_dxp) policy A enforce: valid SCT | resume | https=https, https=https | pass | 10.0.0.5:443 | direct; ClientHello 15 suites, first 009f | - | orig -[NSURLSessionTask resume] | ALLOW |
| netO_resume_deny | NET-O2 -[NSURLSessionTask resume] (resume_dxp) policy A enforce: leaf without SCTs -> cancel | resume | https=https, https=https | fail | 10.0.0.5:443 | direct; ClientHello 15 suites, first 009f | evt20 r=2 | -[NSURLSessionTask cancel] | DENY |
| netO_resume_report | NET-O3 -[NSURLSessionTask resume] (resume_dxp) policy A REPORT-ONLY: leaf without SCTs | resume | https=https, https=https | fail | 10.0.0.5:443 | direct; ClientHello 15 suites, first 009f | evt20 r=1 | orig -[NSURLSessionTask resume] | ALLOW |
| netO_resume_unlisted | NET-O4 -[NSURLSessionTask resume] (resume_dxp) policy A enforce: host not on list | resume | https=https, https=https | - | - | direct | - | orig -[NSURLSessionTask resume] | ALLOW |
| netO_resume_port | NET-O18 -[NSURLSessionTask resume] policy A enforce, no SCTs, URL with explicit port :443 (port gate) | resume | 443=https | - | - | direct | - | orig -[NSURLSessionTask resume] | ALLOW |
| netO_resume_http | NET-O19 -[NSURLSessionTask resume] policy A enforce, no SCTs, http:// scheme (scheme gate) | resume | https=https, http=https | - | - | direct | - | orig -[NSURLSessionTask resume] | ALLOW |
| netO_web_ok | NET-O5 -[WKWebView loadRequest:] policy A enforce: valid SCT | loadRequest | https=https, https=https | pass | 10.0.0.5:443 | direct; ClientHello 15 suites, first 009f | - | orig -[WKWebView loadRequest:] | ALLOW (ret object) |
| netO_web_deny | NET-O6 -[WKWebView loadRequest:] policy A enforce: leaf without SCTs -> nil | loadRequest | https=https, https=https | fail | 10.0.0.5:443 | direct; ClientHello 15 suites, first 009f | evt20 r=2 | - | DENY (ret nil) |
| netO_web_report | NET-O7 -[WKWebView loadRequest:] policy A REPORT-ONLY: leaf without SCTs | loadRequest | https=https, https=https | fail | 10.0.0.5:443 | direct; ClientHello 15 suites, first 009f | evt20 r=1 | orig -[WKWebView loadRequest:] | ALLOW (ret object) |
| netO_auth_pin_ok | NET-O8 WebView auth challenge (CAPWebViewDelegationHandler) policy B enforce: leaf pin matches | auth | - | pass | 10.0.0.5:443 | direct; ClientHello 15 suites, first 009f | - | completion auth | ALLOW (disposition 1 PerformDefaultHandling) |
| netO_auth_pin_bad | NET-O9 WebView auth challenge (CAPWebViewDelegationHandler) policy B enforce: pin mismatch | auth | - | fail | 10.0.0.5:443 | direct; ClientHello 15 suites, first 009f | evt19 r=2 | completion auth | DENY (disposition 2 CancelAuthenticationChallenge) |
| netO_auth_pin_bad_report | NET-O10 WebView auth challenge policy B REPORT-ONLY: pin mismatch | auth | - | fail | 10.0.0.5:443 | direct; ClientHello 15 suites, first 009f | evt19 r=1 | completion auth | ALLOW (disposition 1 PerformDefaultHandling) |
| netO_conn_async_ok | NET-O11 +[NSURLConnection sendAsynchronousRequest:queue:completionHandler:] policy A enforce: valid SCT | conn_async | https=https, https=https | pass | 10.0.0.5:443 | direct; ClientHello 15 suites, first 009f | - | orig +[NSURLConnection sendAsynchronousRequest:queue:completionHandler:] | ALLOW |
| netO_conn_async_deny | NET-O12 +[NSURLConnection sendAsynchronousRequest:queue:completionHandler:] policy A enforce: no SCTs | conn_async | https=https, https=https | fail | 10.0.0.5:443 | direct; ClientHello 15 suites, first 009f | evt20 r=2 | - | DENY |
| netO_conn_sync_ok | NET-O13 +[NSURLConnection sendSynchronousRequest:returningResponse:error:] policy A enforce: valid SCT | conn_sync | https=https, https=https | pass | 10.0.0.5:443 | direct; ClientHello 15 suites, first 009f | - | orig +[NSURLConnection sendSynchronousRequest:returningResponse:error:] | ALLOW (ret object) |
| netO_conn_sync_deny | NET-O14 +[NSURLConnection sendSynchronousRequest:returningResponse:error:] policy A enforce: no SCTs | conn_sync | https=https, https=https | fail | 10.0.0.5:443 | direct; ClientHello 15 suites, first 009f | evt20 r=2 | - | DENY (ret nil) |
| netO_conn_sync_deny_nilerr | NET-O20 +[NSURLConnection sendSynchronousRequest:returningResponse:error:] policy A enforce: no SCTs, error pointer NULL | - | https=https, https=https | fail | 10.0.0.5:443 | direct; ClientHello 15 suites, first 009f | evt20 r=2 | - | no return (crash at 0x64870) |
| netO_conn_start_ok | NET-O15 -[NSURLConnection start] (dxp_start) policy B enforce: pin matches | conn_start | https=https, https=https | pass | 10.0.0.5:443 | direct; ClientHello 15 suites, first 009f | - | orig -[NSURLConnection start] | ALLOW |
| netO_conn_start_deny | NET-O16 -[NSURLConnection start] (dxp_start) policy B enforce: pin mismatch -> cancel | conn_start | https=https, https=https | fail | 10.0.0.5:443 | direct; ClientHello 15 suites, first 009f | evt19 r=2 | -[NSURLConnection cancel] | DENY |
| netO_conn_start_report | NET-O17 -[NSURLConnection start] policy B REPORT-ONLY: pin mismatch | conn_start | https=https, https=https | fail | 10.0.0.5:443 | direct; ClientHello 15 suites, first 009f | evt19 r=1 | orig -[NSURLConnection start] | ALLOW |
| net28_off | NET-T28a tag 0x28=0 (shipped value): host resolves to 2 addresses, first refused, second serves a valid SCT | nw_endpoint_create_host | - | fail | 10.0.0.5:443 | direct | evt20 r=2 | - | nw_endpoint_create_host DENY |
| net28_on | NET-T28b tag 0x28=1: host resolves to 2 addresses, first refused, second serves a valid SCT | nw_endpoint_create_host | - | pass | 10.0.0.5:443, 10.0.0.8:443 | direct; ClientHello 15 suites, first 009f | - | - | nw_endpoint_create_host ALLOW |
| net28_on_allbad | NET-T28c tag 0x28=1: host resolves to 3 addresses, all serve a leaf without SCTs | nw_endpoint_create_host | - | fail | 10.0.0.5:443, 10.0.0.8:443, 10.0.0.9:443 | direct; ClientHello 15 suites, first 009f | evt20 r=2 | - | nw_endpoint_create_host DENY |
| net29_on | NET-T29a tag 0x29=1 (shipped value): system HTTP proxy set, valid SCT upstream; probe ClientHello cipher list recorded | nw_endpoint_create_host | - | pass | 10.9.9.9:8888 | CONNECT via proxy; ClientHello 15 suites, first 009f | - | - | nw_endpoint_create_host ALLOW |
| net29_off | NET-T29b tag 0x29=0: system HTTP proxy set, valid SCT upstream; probe ClientHello cipher list recorded | nw_endpoint_create_host | - | pass | 10.9.9.9:8888 | CONNECT via proxy; ClientHello 15 suites, first c030 | - | - | nw_endpoint_create_host ALLOW |
| net29_off_noproxy | NET-T29c tag 0x29=0: no system proxy, valid SCT; probe ClientHello cipher list recorded | nw_endpoint_create_host | - | pass | 10.0.0.5:443 | direct; ClientHello 15 suites, first c030 | - | - | nw_endpoint_create_host ALLOW |
