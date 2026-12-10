# Telemetry format

The runtime reports findings over two independent channels:

1. **Incident upload.** Every report becomes a protobuf `Incident`, is queued on
   disk and is sent by a worker thread as a plain `POST /api/send` to
   `aws-gate.licelus.com:9443` over the runtime's own mbedTLS client.
2. **Sealed crash blob.** Before a wipe or crash reaction the raw event buffer is
   encrypted to a fixed X25519 server key (`rasp_evt_seal`) and the 224-byte
   result is loaded into `x0`-`x28` right before a deliberate jump to address 0,
   so it ends up in the iOS crash report.

Everything below was read from the binary and checked against the real code
running on the Chomper bench ([11](11-test-bench.md)); the samples in
[`data/telemetry/`](../data/telemetry/) are produced by
[`tools/telemetry/capture.py`](../tools/telemetry/capture.py) and decoded by
[`tools/telemetry/dpdecode.py`](../tools/telemetry/dpdecode.py). The schema is in
[`tools/telemetry/dexprotector_telemetry.proto`](../tools/telemetry/dexprotector_telemetry.proto).

| Item | Status |
|---|---|
| Protobuf schema (24 nanopb messages) | field numbers, types, widths, repeated/oneof exact; names derived from the filling code |
| Incident envelope and the five payloads this build emits | reversed and captured |
| `rasp_evt_seal` format and crypto | reversed; ciphertext opened with the ephemeral scalar captured in the emulator |
| Queue files, uploader state, install id | reversed and captured, MD5 trailers verified |
| HTTP request, HMAC signature, batching, retry | reversed and captured; signature reproduced offline |
| Response handling | status line only, reversed |
| Server certificate check of the upload connection | located, not reversed in detail (stubbed on the bench) |
| Opening real sealed blobs | not possible: needs the server's X25519 private key |

## Pipeline

```mermaid
flowchart TB
    D["detector"] --> R["rasp_report_threat 0x7D5A0"]
    R -->|enforce| SE["rasp_report_sink_enforce 0x195200<br/>route 21"]
    R -->|observe| SO["rasp_report_sink_observe 0x193E90<br/>route 18"]
    N1["network CT probe 0x196008"] -->|route 20| ENV
    N2["network pinning 0x197814"] -->|route 19| ENV
    L["RtcStatus linkUser: 0x143984"] -->|route 22| ENV
    SE --> ENV["rasp_report_envelope 0x194544<br/>Incident fields 1-16, 25-28"]
    SO --> ENV
    ENV --> PB["pb_encode_to_buffer 0x156D5C"]
    PB --> Q["telem_queue_push 0x15C188<br/>max 10 items"]
    Q -->|persist| F[("pb-ID.pb<br/>QueueRecord + MD5")]
    Q --> W["telem_upload_thread 0x15FB60"]
    W --> T["telem_append_dpat_tags 0x1786E8<br/>field 23, off in this build"]
    T --> H["telem_https_post 0x16A9B4<br/>mbedTLS, HMAC header"]
    H --> S["aws-gate.licelus.com:9443/api/send"]
    D -->|wipe or crash reaction| SEAL["rasp_evt_seal 0x1475B0<br/>X25519 + AES-128-GCM"]
    SEAL --> REG["x0-x28 then BR 0<br/>crash report"]
```

## Incident (`0x1B9950`)

nanopb 0.4, 28 fields, `0x518`-byte C struct. The envelope is filled by
`dp_report_build_incident_header` (`0x166A40`) and `rasp_report_envelope`
(`0x194544`); string fields are callbacks, integers are proto3 singular.

| # | Type | Name | Source | Example |
|---|---|---|---|---|
| 1 | int32 | `schema_version` | constant | `2` |
| 2 | string | `status` | constant | `blocked` |
| 3 | string | `session_id` | UUID made at telemetry init (per process) | `01a26029-5f0c-480b-...` |
| 4 | string | `install_id` | `Library/.iuid0xdd` | `01a26029-5f5c-4c74-...` |
| 5 | string | `incident_id` | new UUID per incident | `01a26029-6129-4b97-...` |
| 6 | string | `app_id` | transport config | `c885ca7b-73f6-43eb-9710-62ca89d38cb2` |
| 7 | string | `f7` | context `+368` | empty in every capture |
| 8 | string | `bundle_id` | transport config | `com.revolut.revolut` |
| 9 | string | `f9` | never set | |
| 10 | string | `device` | `uname()`: `version` + space + `machine` | `Darwin Kernel Version 20.1.0: ... iPhone13,1` |
| 11 | message | `f11` (`DeviceInfo`, 11 fields) | never set | |
| 12 | uint64 | `timestamp_ms` | Unix time in ms | `1796909341914` |
| 13 | string | `platform` | transport config | `iOS` |
| 14 | string | `os_version` | `dp_os_version_string` (`0x19949C`) | `Version 14.2.1 (Build 18B121)` |
| 15 | uint64 | `f15` | always 0 | |
| 16 | string | `sdk_build` | transport config | `20261106-202612031347` |
| 17-22, 24 | oneof | `payload` | see below | |
| 23 | repeated `Tag` | `tags` | max 16, appended at send time | `dpat.*` |
| 25 | string | `app_version` | transport config | `10.159` |
| 26 | string | `app_build` | transport config | `33817` |
| 27 | string | `sdk_commit` | decrypted constant | `fd7623a5f5c96ec67406a0b57ecaf9948e0a7b86` |
| 28 | string | `bundle_id_runtime` | `CFBundleIdentifier`, only if it differs from field 8 | |

All UUIDs come from `dp_uuid_time_new` (`0x161A18`): the first 48 bits are the
Unix time in milliseconds, the version nibble is `4`. The decoder prints the
embedded time.

### Payloads

`which_payload` (`+0x188`) selects the payload and is also sent as the
`A-Gate-Route` header and stored as the queue record's `route`.

| Route | Message | Producer | Fields | Persisted |
|---|---|---|---|---|
| 18 | `ObserveReport` `0x1B9630` | observe sink `0x193E90` | 1 `code` int32, 2 `event` string | yes |
| 19 | `NetworkReport` `0x1B9658` | `rasp_report_net_pin_event` `0x197814` | see below, `check = 16` | yes |
| 20 | `NetworkReport` `0x1B9658` | `rasp_report_net_ct_event` `0x196008` | see below, `check = 17` | yes |
| 21 | `EnforceReport` `0x1B9760` | enforce sink `0x195200` | oneof; only 2 `threat` = {1 `code`, 2 `event`, 3 repeated string, 4 repeated `KeyValues`} is used | yes |
| 22 | `LinkUser` `0x1B9788` | `rasp_report_link_user` `0x1959C0` | 1 `user_id` string, 2 int64 (0) | no |
| 17, 24 | `Payload17` `0x1B9608`, `Payload24` `0x1B98D8` | none | schema present, no writer in this build | |

`NetworkReport`: 1 `time` (ISO 8601 with ms), 2 `host`, 3 `port` (443 for an
`https` URL), 4 bool (1 in every capture), 5 repeated bytes `chain` (served
certificates as PEM), 6 repeated bytes `pins` (configured pins, pin report only),
7 `check`, 8 string (empty), 9 `mode` (1 report only, 2 enforce, as in the
network-module config, [08](08-network-module.md)).

`code` is the threat code from [05](05-detections.md) (761, 796, 797, 752,
4096, ...). `event` is the event buffer of the detector as lowercase hex:

| Byte | Following | Writer |
|---|---|---|
| `0x81` | u16 LE event id | `rasp_evt_put_tag` `0x146680` |
| `0x82` | u16 LE value | `0x146E0C` |
| `0x83` | u16 LE value | `0x1471E8` |
| other | raw byte | `0x146BF4` |

Examples from the bench: `812600` = event 38 (`/var/jb`), `813100` = event 49,
`811900820300820300` = event 25 with values 3, 3 (developer mode, iOS 17).

### Upload diagnostics (`dpat.*`)

`telem_append_dpat_tags` (`0x1786E8`) appends `Tag` records (field 23) to the
encoded body before each attempt, but only when a flag in the uploader state
(`+32`) is set. It is clear in this build, so real requests carry no tags; the
`retry_dpat` sample forces it. Values are decimal strings.

| Key | Value |
|---|---|
| `dpat.first_time` | ms time of the first attempt of the current batch |
| `dpat.batch_time` | ms time the current flush started |
| `dpat.this_time` | ms time of this attempt |
| `dpat.previous_http_status` | status of the previous attempt, if non-zero |
| `dpat.previous_error` | transport error of the previous attempt, if non-zero |
| `dpat.queue_size` | queued items |
| `dpat.try_count` | attempts in the current batch |
| `dpat.idx` | per-process attempt counter |

## Files

All paths are below `$HOME/Library`. The queue root is
`<app_id>-<bundle_id>`, here
`Library/c885ca7b-73f6-43eb-9710-62ca89d38cb2-com.revolut.revolut/`.
Files marked MD5 are written by `dp_write_file_md5` (`0x1589F8`):
`open(O_WRONLY|O_CREAT|O_TRUNC, 0666)`, data, then the 16-byte MD5 of the data;
readers (`0x1594A4` with flag 1) reject a file whose trailer does not match.

```mermaid
flowchart LR
    L["Library"] --> I[".iuid0xdd<br/>16-byte install id"]
    L --> R["APPID-BUNDLE"]
    R --> S[".dexp-queue.s<br/>UploaderState + MD5"]
    R --> LL[".dexp-ll<br/>directory"]
    R --> Q[".dexp-queue"]
    Q --> OLD[".incidents.q<br/>legacy, deleted"]
    Q --> R0[".incidents.r.00"]
    R0 --> V["version<br/>sdk_build text"]
    R0 --> P["pb"]
    P --> F["pb-INCIDENTID.pb<br/>QueueRecord + MD5"]
```

| File | Format |
|---|---|
| `.iuid0xdd` | install id, 16 raw UUID bytes. Read at init; if missing a UUID handed in by the caller is used when valid, else a new one is generated and written (`telem_install_id_load` `0x1638FC`) |
| `.iuid0xde` | read into a second buffer when present; not created by this build |
| `.dexp-queue.s` | `UploaderState` (`0x1B9978`) + MD5: 1 `first_time_ms` uint64, 2 `try_count` int32, 3 string (unset), 4 `previous_http_status` int32, 5 `previous_error` int32. Rewritten before and after every flush (`telem_state_save` `0x17AC1C`) |
| `.dexp-ll/` | directory created at init for the CT log list cache (log-list thread `0x1756F0`, not exercised) |
| `.dexp-queue/.incidents.q` | older queue layout; removed recursively at init |
| `.dexp-queue/.incidents.r.00/version` | `sdk_build` as text, no trailer. If it differs from the running build, `pb/` is wiped and recreated |
| `.dexp-queue/.incidents.r.00/pb/pb-<incident_id>.pb` | `QueueRecord` (`0x1B99A0`) + MD5: 1 `id` (= `incident_id`), 2 `route` (decimal string), 3 the encoded `Incident` |

`telem_queue_dir_init` (`0x15CCB8`) creates the directories with mode `0700`;
if the queue directory cannot be created, persistence is switched off (queue
flag `+1120`) and incidents stay in memory. At start the existing `pb-*.pb`
files are loaded back into the queue (`0x15B6D0`); files that fail to read or
decode are deleted.

Queue limits (`telem_queue_push` `0x15C188`): an item larger than 1 MiB is
dropped; when more than 10 items are queued the oldest one and its file are
removed (`0x15DF68`). Route 22 is queued with persist = 0 and never reaches
disk.

## Upload

`telem_upload_thread` (`0x15FB60`) loops while its run flag is set:

```mermaid
sequenceDiagram
    participant T as upload thread
    participant Q as queue
    participant H as telem_https_post
    participant S as aws-gate.licelus.com
    loop until stopped
        T->>Q: trylock, save .dexp-queue.s
        loop while queue not empty
            T->>Q: peek item
            T->>H: headers + body
            H->>S: TLS connect, POST /api/send
            S-->>H: status line
            alt status 200-299
                T->>Q: pop item, remove pb file
            else error or other status
                T->>T: keep item, stop batch
            end
        end
        T->>Q: save .dexp-queue.s, unlock
        T->>T: sleep 1 s after success, else backoff
    end
```

- Items go one per request, oldest first, a new TLS connection each time
  (`Connection: close`). The first failure ends the flush; the item stays queued.
- Backoff: after a successful flush the delay returns to the base, 1 s. After a
  failed flush `delay = delay + rand() % delay + 1`, capped at 1800 s.
  An empty queue counts as success, so an idle uploader wakes once a second.
- `telem_send_item` (`0x168244`) fails at once, which counts as a failed
  attempt, unless the transport context reports it is ready (byte `+264`, or a
  non-null pointer at `+640`).

### Request

Captured from the bench (`data/telemetry/jb_var_jb/003_request_200.http`):

```
POST /api/send HTTP/1.1
Connection: close
Host: aws-gate.licelus.com:9443
Content-Length: 442
Content-Type: application/protobuf
A-Gate-Route: 21
Id: 01a26029-6129-4b97-b620-4faae59432d1
Credential: DEXP-HMAC-SHA256
Authorization: c885ca7b-73f6-43eb-9710-62ca89d38cb2
Signature: 85c97e2ef4b48b4b0a2d8c0544c2a15bbbb1ce264702d179a940621d54fd4e13

<442 bytes: encoded Incident>
```

| Header | Value |
|---|---|
| `A-Gate-Route` | `which_payload` of the incident (only if the item has a route) |
| `Id` | `incident_id` (only if the item has an id) |
| `Credential` | constant `DEXP-HMAC-SHA256` |
| `Authorization` | `app_id` |
| `Signature` | `hex(HMAC-SHA256(key = unhex(API token), msg = body))` (`telem_hmac_signature` `0x16740C`); the token is `bb3687395901ec5578cc43d61f8c74d113a0ab7a3d5958093c921391c545cd04` from the transport config |

The body is the raw protobuf: no compression, no application-level encryption,
no batching of several incidents into one body. The last three headers are only
added when the HMAC key is configured. The signing key ships in the binary, so
the signature authenticates the SDK build, not the device.

Transport (`telem_https_post` `0x16A9B4`): mbedTLS `ctr_drbg` seeded from
`/dev/urandom` with a fixed personalisation string, `mbedtls_net_connect` to
host and port parsed from the URL, `ssl_config_defaults(client, stream,
default)`, SNI set to the host, handshake, then `telem_verify_server_cert`
(`0x17440C`) checks the peer chain with the runtime's own X.509 and log-list
code. Headers and body are written with `telem_ssl_write_all` (`0x16D190`).
NSURLSession and the system proxy are not used.

### Response

`telem_read_http_status` (`0x16D5EC`) reads at most 4095 bytes until the first
CRLF and parses it with `sscanf("HTTP/%*d.%*d %d")`. Headers and body are
ignored. `200 <= status < 300` is success; any other status, a parse failure or
a transport error leaves the item in the queue. The status goes to
`dpat.previous_http_status` / `UploaderState.previous_http_status`; transport
failures are recorded as error codes:

| Code | Failure |
|---|---|
| 8 | server certificate check failed or no peer certificate |
| 9 | RNG seeding |
| 10 | `mbedtls_net_connect` |
| 11 | `mbedtls_ssl_config_defaults` |
| 12 | `mbedtls_ssl_setup` |
| 13 | `mbedtls_ssl_set_hostname` |
| 14 | handshake |
| 15 | writing the headers |
| 16 | writing the body |
| 17 | reading or parsing the status line |
| 19 | no server-check configuration |

The `retry_dpat` sample shows a 500 followed by a 200: the second request carries
`dpat.previous_http_status = 500` and `dpat.try_count = 2`, and
`.dexp-queue.s` holds `previous_http_status = 500` in between.

## Sealed crash blob (`rasp_evt_seal`, `0x1475B0`)

`rasp_evt_seal(in, len, out, cap)` is called with the detector's raw event
buffer (not hex) and `cap = 0xE0`:

| Offset | Size | Content |
|---|---|---|
| 0 | 1 | `0x01` |
| 1 | 2 | key id, `02 00` (`0x1BCCB8`) |
| 3 | 1 | `(n + 48) & 0xFF`, `n = min(len, cap - 52)` |
| 4 | 32 | ephemeral X25519 public key |
| 36 | 16 | GCM tag |
| 52 | n | ciphertext |
| 52+n | rest | random padding (`/dev/urandom`) |

`dp_evt_seal_encrypt` (`0x1801C`) is mbedTLS ECIES:

```mermaid
flowchart LR
    E["ephemeral X25519 key<br/>ctr_drbg"] --> X["X25519 with server key<br/>582f5b94...2cdb2f"]
    X --> K["HKDF-SHA256<br/>no salt, no info, 32 bytes"]
    K --> A["AES-128-GCM<br/>key okm 0-15, IV okm 16-31"]
    P["event buffer, max 172 bytes"] --> A
    A --> O["eph pub, tag, ciphertext"]
```

- Curve id 9 (Curve25519) and MD type 9 (SHA-256) in mbedTLS 3 numbering.
- Server public key (`0x1BCCBA`):
  `582f5b94875dbb3f047003a672bea9d29b42c78c5b928f2483ddf5a79c2cdb2f`.
- The 16-byte IV is the second half of the HKDF output; no associated data.

After sealing, 23 of the 29 call sites (debugger, emulator, injected-thread,
camera and integrity checks, monitor ticks) call the wipe reaction, load the
224 bytes into `x0`-`x17` and `x19`-`x28` (little endian, `x18` skipped), clear
`fp`, `lr` and `sp` and branch to `x30 = 0`. The process dies with a crash
report whose register state is the sealed blob. The remaining sites (block
screen, its OK button handler, four dispatcher sites) seal into a buffer the
same way; what they do with it afterwards was not followed. `dpdecode.py` accepts an `.ips` file and
rebuilds the blob from the crashed thread's registers.

The blob cannot be opened without the server's X25519 private key, which is
not in the binary. The white-box keys ([09](09-whitebox-aes.md)) are not
involved in telemetry, and the secp256k1 key of the transport config only
verifies the signed CT log list ([08](08-network-module.md)). On the bench the
ephemeral scalar is read at `ecp_mul` (`0x123CBC`); recomputing
`X25519(eph, server_pub)` gives the HKDF input seen at `mbedtls_hkdf`
(`0x12B274`) and opens the captured blob (`811500`, event 21, `P_TRACED`).

## Keys and constants

| Use | Value |
|---|---|
| HMAC-SHA256 key for `Signature` | unhex(`bb3687395901ec5578cc43d61f8c74d113a0ab7a3d5958093c921391c545cd04`) |
| `Authorization`, `app_id` | `c885ca7b-73f6-43eb-9710-62ca89d38cb2` |
| Endpoint | `https://aws-gate.licelus.com:9443/api/send` |
| Seal public key (X25519), key id `0x0002` | `582f5b94875dbb3f047003a672bea9d29b42c78c5b928f2483ddf5a79c2cdb2f` |
| CT log list signature key | secp256k1 PEM in `rasp_telemetry_init` (`0x191074`) |

## Capturing on the bench

`capture.py` runs a bench scenario with the report sinks enabled and the app
container writable, dumps every encoded message and every sealed blob, then
calls `telem_upload_flush` (`0x15FEE4`) once per `--status` value. No socket is
opened: `mbedtls_net_connect`, the handshake, `telem_verify_server_cert` and
`close_notify` are stubbed, the plaintext request is taken at
`telem_ssl_write_all` and `mbedtls_ssl_read` returns a canned status line.

```bash
python3 tools/telemetry/capture.py --scenario jb_var_jb --out data/telemetry/jb_var_jb
python3 tools/telemetry/capture.py --scenario jb_var_jb --status 500,200 --dpat --out data/telemetry/retry_dpat
python3 tools/telemetry/capture.py --scenario debugger_ptraced --ticks 1,0 --link-user user-1234 --out data/telemetry/debugger_ptraced
python3 tools/telemetry/capture.py --scenario netA_nosct --ticks 0,0 --out data/telemetry/netA_nosct
python3 tools/telemetry/dpdecode.py data/telemetry/*/*.http data/telemetry/debugger_ptraced/003_seal_out.bin
python3 tools/telemetry/dpdecode.py data/telemetry/jb_var_jb/Library/*/.dexp-queue.s
```

| Sample | Contents |
|---|---|
| `jb_var_jb` | route 21, code 797, event 38 |
| `jb_files` | route 18, code 761, event 49 |
| `devmode_ios17` | two route 18 incidents (4096 and 796, event 25 with values) |
| `debugger_ptraced` | route 21, code 752; two sealed blobs with `seal_keys.json`; route 22 after `linkUser:` |
| `netA_nosct` | route 20, CT failure, served chain |
| `netB_pin_bad` | route 19, pin failure, chain and configured pin |
| `retry_dpat` | 500 then 200, forced `dpat.*` tags, uploader state in between |

Each sample directory holds `NNN_incident.pb` (as encoded), `NNN_request_<status>.http`
(headers and body as written to TLS), `NNN_uploader_state.pb`, the copied
`Library/` tree and `capture.json`. The queue files are still present after a
200 because Chomper's `unlink` looks up the virtual path on the host and fails;
the runtime does call `remove()` on them.

Repeated reports of the same finding in later monitor ticks did not produce new
incidents on the bench (one incident per finding per process).

## Function map

| Address | Name |
|---|---|
| `0x193E90` / `0x195200` | `rasp_report_sink_observe` / `rasp_report_sink_enforce` |
| `0x194544` | `rasp_report_envelope` |
| `0x166A40` | `dp_report_build_incident_header` |
| `0x1959C0` / `0x196008` / `0x197814` | `rasp_report_link_user` / `rasp_report_net_ct_event` / `rasp_report_net_pin_event` |
| `0x1685E8` / `0x168694` | `telem_enqueue_incident` / `telem_queue_item_from_incident` |
| `0x156D5C` / `0x18EB64` | `pb_encode_to_buffer` / `pb_encode` (nanopb) |
| `0x15C188` / `0x15E87C` / `0x15CCB8` | `telem_queue_push` / `telem_queue_persist_item` / `telem_queue_dir_init` |
| `0x1589F8` | `dp_write_file_md5` |
| `0x15FB60` / `0x15FEE4` / `0x168244` | `telem_upload_thread` / `telem_upload_flush` / `telem_send_item` |
| `0x167D50` / `0x16740C` | `telem_build_http_headers` / `telem_hmac_signature` |
| `0x16A9B4` / `0x16D190` / `0x16D5EC` | `telem_https_post` / `telem_ssl_write_all` / `telem_read_http_status` |
| `0x1786E8` / `0x17AC1C` | `telem_append_dpat_tags` / `telem_state_save` |
| `0x1638FC` / `0x161A18` | `telem_install_id_load` / `dp_uuid_time_new` |
| `0x1475B0` / `0x1801C` | `rasp_evt_seal` / `dp_evt_seal_encrypt` |
