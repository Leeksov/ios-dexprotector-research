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
