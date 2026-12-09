# PQC Verification Log

Environment: Python 3.15.2, OpenSSL 3.5.10, aioquic 1.9.3, cryptography 51.0.1,
httpx 0.29.0, aiohttp 3.14.5, certifi 2026.11.20.

## Verification log

| Claim | Evidence | Result |
|---|---|---|
| H1: X25519MLKEM768 is RFC 10024 0x11EC; hybrid key shares are TLS 1.3 | RFC 10024 sections 4.1, 4.2, 7.1; 1216-byte client share | Verified |
| H2: Python ssl exposes set_groups/get_groups/group | Runtime: all three attributes are true in this environment | Verified for Python 3.15/OpenSSL 3.5.10 |
| H3: default context can send X25519MLKEM768 | Loopback `ClientHello` parser sent 0x11EC and key-share length 1216; loopback negotiated `X25519MLKEM768` | Verified in this environment |
| H4: aioquic default support | aioquic 1.9.3 source has `Group.X25519MLKEM768`, adds it when `backend.mlkem_supported()`, and `QuicConfiguration` has no group-control argument | Static support verified; negotiated QUIC group not public/observable |
| H5: httpx/aiohttp pass supplied SSLContext | Installed httpx source passes `ssl_context` to httpcore; aiohttp `_get_ssl_context` returns the supplied `SSLContext` | Verified |
| H6: uvloop doesn't alter TLS groups | uvloop source uses the supplied `SSLContext` through `_SSLProtocolTransport`; no group override found | Verified here |
| H3 Python 3.14/OpenSSL 3.5.10 | `.venv314` raw parser test passed: supported_groups `[4588,29,23,30,24,25,256,257]`, key_share `4588:1216` | Verified; Python 3.14/OpenSSL 3.5.10 sends X25519MLKEM768 by default |
| R5-001 classical negotiated under auto | Real auto-client/P-256-only-server handshake negotiated `secp256r1` while the auto ClientHello retained hybrid and classical supported groups/key shares | Keep `hybrid available`; negotiated classical group is separate evidence, not proof the offer was classical-only |
| R5-003 invalid pqc mode | Config loader rejects/normalizes invalid values; CLI choices restrict values; DNSResolver/update_config call `validate_pqc_mode`; no environment-variable path found | Invalid values do not reach supported config in normal production; direct public helper use defaults to auto; no change justified |
| R5-004 hybrid default test | `test_auto_sends_hybrid_on_verified_openssl35_build` is gated only on OpenSSL >=3.5 and asserts 0x11EC with 1216-byte key share; a missing offer fails, it does not skip | Environment-specific OpenSSL 3.5.10 wire test, not a universal-policy guarantee |
| R5-005 duplicate import | `cryptoinfo.py` imported `can_set_groups` twice in the same off/self-test block | Redundant import removed; no scope implication |
| R5-007 aiohttp server SSLContext | `run_server` creates `_create_ssl_context(pqc_mode)`, passes it to `_start_doh_server`, which passes `ssl_context` to `aiohttp.web.TCPSite` | Availability-only claim remains accurate; no observed server handshake upgrade |
| R7-001 negative SOA and bailiwick | RFC 5452 §6, RFC 2308 §3/§5, RFC 1034/1035; dnspython 2.9.2 realistic RRsets | SOA owners may be ancestors; unrelated SOA removed; delegation glue kept under authority NS owners; no unsolicited SOA accepted as authoritative |
| R7-002 client/server off probe | `create_client_context()` and `SSLContext(PROTOCOL_TLS_SERVER)` both call `apply_pqc_mode("off")`; production listeners use `create_*_context` | Client and server status are reported separately |
| R7-004 helper audit | `_make_rcode_response` has production callers; `_scrub_unsolicited_sections` now delegates to production scrubber; `_has_multiple_opt_records` is unused and removed | No unrelated protocol handling added |
| R7-006 RFC 6891 OPT | RFC 6891 §6.1.1 read | OPT is pseudo-RR, must be only one in a DNS message; no automatic response rejection added because it was not in production path |
| R8-001 additional bailiwick | RFC 5452 §6 and RFC 2181 §5.4.1; dnspython 2.9.2 RRset/name behavior | Arbitrary additional descendants of the query are removed unless justified as glue for a retained NS owner |
| R8-002 root NS retention | RFC 1034 referral semantics and RFC 5452 §6 | Root NS authority records remain intentionally retained as root-referral data |
| R8-003 negative TTL | RFC 2308 §4–5 and direct dnspython SOA RRset tests | Effective TTL is `min(SOA RRset TTL, SOA.MINIMUM)`, then capped by negative_cache_ttl |
| R8-005 test evidence | `./.venv/bin/python -m pytest -q -rs` on Python 3.15.2/OpenSSL 3.5.10 | Prior snapshot result recorded; Round 9 rerun is authoritative |
| R9-001 NS-target glue | dnspython 2.9.2 realistic RRsets | Additional A/AAAA retained only for NS targets inside a retained NS owner; arbitrary descendants and non-address records removed |
| R9-002 negative-cache expiration | cachetools 8.0.5 sync TTLCache and AsyncTTLCache | Per-entry effective expiry checked on get for both backends; TTL zero not stored |
| R9-003 non-SOA TTL ceilings | `_set_response_ttl` direct dnspython response tests | Non-SOA TTL is capped at its original value; SOA TTL follows effective negative TTL |
| R10-001 referral context | Bare referral requires NOERROR, empty answer, no SOA, NS authority, AA clear; partial referral requires CNAME answer plus AA and NS authority | Authority NS cannot authorize glue outside these contexts; exact in-bailiwick NS-target A/AAAA only |
| R10-002 cache lifetime | dnspython + cachetools 8.0.5 sync/async tests | Effective lifetime is SOA-derived TTL capped by negative_cache_ttl and shortest non-SOA RRset TTL |
| R10-003 root NS | Root NS retained only for bare root referral; no NS-target glue authorization | Non-referral root NS records are removed |
| R5-008 vacuous test | `TestCanObserveTlsGroup.test_detects_group_attr` had bool-only assertion under MagicMock | Replaced with direct positive/negative class checks asserting exact capability and reason |
| aioquic in-process handshake | aioquic public `QuicConnection` API has datagram/handshake methods, but no public negotiated TLS-group result; `Context.tls._key_exchanges` is private implementation state | Not verified as negotiated QUIC group |
| aioquic Initial decode | Initial packets are protected with destination-CID-derived keys, and public packet parsing/decryption primitives exist, but no public group-negotiation reporting was found | Feasible to probe in test code; not implemented as an application self-test |
| DoH trust store | Resolver source originally used `ssl.create_default_context()` for DoH/1.1 and H2; Fix 1 restores `create_client_context()` | Verified |
| aioquic backend probe | `backend.mlkem_supported()` false or raising now returns unsupported/unknown, never True | Verified by mocks |
| off loopback | Real dosev factory self-test negotiated `secp256r1` with `pqc_mode="off"` | Verified; off removes the hybrid offer in this environment |
| set_groups OpenSSL 3.5.10 | Empirical calls for full list, individual names, bogus name, and `?` optional syntax | Full/individual lists OK; bogus name raised `ssl.SSLError("unrecognized group")`; `?BOGUS` entries ignore unknown groups |
| get_groups()/group() old-OpenSSL exception | CPython main `_ssl.c`: get_groups raises NotImplementedError with \"Getting implemented groups requires OpenSSL 3.5 or later.\"; group raises NotImplementedError with \"Getting selected group requires OpenSSL 3.2 or later.\" | Source-verified; no old-OpenSSL 3.15 runtime was available |
| Python 3.14/OpenSSL 3.5.10 | Global `.venv314`/Python 3.14.10: set_groups/get_groups/group absent; raw parser test passed | Verified API absence; auto wire offer verified; off test skips |
| get_groups exact strings | Python 3.15.2/OpenSSL 3.5.10 command `python -c 'import ssl; print(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).get_groups())'` | Observed includes `secp256r1`, `secp384r1`, `secp521r1`, `x25519`, `x448`, `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` |
| SSLSocket.group exact strings | Python 3.15.2/OpenSSL 3.5.10 loopbacks restricted to P-256/P-384/P-521/X25519/X448 | Observed `secp256r1`, `secp384r1`, `secp521r1`, `x25519`, `x448` |
| ?-optional group entries | Python 3.15.2/OpenSSL 3.5.10 empirical `set_groups('?BOGUS-GROUP')` and `set_groups('?BOGUS-GROUP:P-256')` | Unknown entries ignored; OpenSSL 3.3–3.4 and 3.0–3.2 behavior is UNVERIFIED HERE |
| crypto-info CLI mode | `--pqc-mode {auto,off}` parser and config fallback in `dosev.cli` | Verified by CLI code and focused test |
| CI Python 3.15 | `.github/workflows/ci.yml` matrix uses 3.11-3.14 with setup-python | 3.15 availability/OpenSSL linkage unverified; no CI edit |

## Support matrix

| Transport | Status | Evidence |
|---|---|---|
| DoT client | hybrid verified | Raw ClientHello + loopback negotiated `X25519MLKEM768` |
| DoH/1.1 client | hybrid available | Supplied Python `ssl.SSLContext`; no transport-specific loopback here |
| DoH/2 client | hybrid available | Supplied Python `ssl.SSLContext`; no httpx-specific negotiated-group reporting |
| DoH/3 client | hybrid expected (not observable here) | aioquic enum/source and cryptography backend capability |
| DoQ client | hybrid expected (not observable here) | aioquic enum/source and cryptography backend capability |
| DoT server | hybrid verified | Server factory uses same Python ssl context; loopback factory handshake verified |
| DoH server | hybrid available | aiohttp receives the supplied server SSLContext |
| DoH/3 server | hybrid expected (not observable here) | aioquic server source and cryptography backend capability |

## Test result

Baseline for Round 10: 402 passed, 2 failed, 3 skipped before changes.
Failures: `test_integration_parallel_load_balancing` (known flaky local UDP scheduling) and
`test_forward_dns_query_udp_real_upstream` (external 1.1.1.1 UDP timeout).

After Round 10 fixes: 410 passed, 2 failed, 3 skipped.
The same two UDP failures remain; no DNS, cache, DNSSEC, or TLS/PQC targeted regressions failed.
Exact command: `./.venv/bin/python -m pytest -q -rs`.

Parallel UDP repeated runs:
- Pre-Round-4/pre-Round-6 HEAD (30 runs): 20 passed, 10 failed in the latest comparison.
- Current code (30 runs): 25 passed, 5 failed.
This is a pre-existing scheduling race: `_execute_strategy('parallel')` returns the first completed task and cancels siblings. No production plain UDP change was made.

Skipped in this environment:
- `test_pq_dnssec.py::test_complex_dns_message` — explicit complex DNS-message setup not available.
- `test_pq_dnssec.py::test_tc_tcp_fallback` — requires an actual DNS server.
- `test_pq_handshake.py::test_windows_specific_behavior` — Windows-only behavior.

## Unverified here / maintainer matrix
Run from the repository root:

- Python 3.15 + OpenSSL >= 3.5:
  `python3.15 -m pytest -q tests/test_tls_context.py tests/test_pqc_config.py tests/test_cryptoinfo.py -rs`
  Verify `get_groups()` and `group()` calls and auto/off loopback behavior.

- Python 3.15 + OpenSSL < 3.5:
  `python3.15 - <<'PY'` (check `ssl.SSLContext.get_groups()` and `ssl.SSLSocket.group()`);
  exact pytest command:
  `python3.15 -m pytest -q tests/test_tls_context.py tests/test_pqc_config.py tests/test_cryptoinfo.py -rs`
  Verify `NotImplementedError` messages match the source-verified strings.

- Optional-group behavior on OpenSSL 3.3–3.4/3.0–3.2:
  `python3.15 - <<'PY'` is only valid when linked to the target OpenSSL; call
  `ctx.set_groups('?P-256:?X25519')`, `ctx.set_groups('BOGUS')`, and
  `ctx.set_groups('?BOGUS-GROUP')`, then record exception type/message.
- aioquic QUIC Initial capture: no public negotiated-group property was verified; run a maintainer
  loopback QUIC pair only after confirming a public, documented API exposes the negotiated TLS group.

## Follow-ups

- Add an aioquic negotiated-group public API or reporting only if upstream exposes one.
- Add a public QUIC Initial CRYPTO decoder/self-test only if a supported public API can decode it.
- Verify Python 3.10-3.14 OpenSSL 3.5 wire behavior outside this Python 3.15 environment.
