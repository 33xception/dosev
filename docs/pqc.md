# Post-Quantum Key Exchange

dosev uses standards-based hybrid key exchange where the installed TLS stack implements it.
The X25519MLKEM768 group is defined by RFC 10024 (IANA 0x11EC) and uses a 1216-byte
client key share.

## Transport support

| Transport | This environment |
|---|---|
| DoT client/server | Hybrid available with Python 3.15 / OpenSSL 3.5.10; verified by loopback where the negotiated group is readable |
| DoH/1.1 client/server | Hybrid available through the supplied Python `ssl.SSLContext` |
| DoH/2 client/server | Hybrid available through the supplied Python `ssl.SSLContext` |
| DoH/3 client/server | Hybrid expected, not negotiated-group observable with aioquic 1.9.3 and cryptography 51 |
| DoQ client/server | Hybrid expected, not negotiated-group observable with aioquic 1.9.3 and cryptography 51 |

Support depends on the runtime. Older Python/OpenSSL/aioquic combinations report
`unknown` or `classical only` honestly from available evidence.

## `pqc_mode`

- `auto` leaves TLS group selection to the stack. It does not retry or fall back if a
  handshake fails.
- `off` calls `SSLContext.set_groups()` with a classical-only list on Python builds that
  expose this API. aioquic 1.9.3 exposes no public `QuicConfiguration` group control, so
  `off` cannot enforce classical-only behavior for DoH/3 or DoQ and startup logging names
  this limitation.

The first classical-list attempt uses `?`-prefixed optional entries. OpenSSL ignores a
`?`-prefixed group that is not implemented; an unknown entry without `?` raises
`ssl.SSLError`. If applying the full list fails, dosev tries progressively smaller
classical lists (`P-256:P-384:P-521:X25519`, `P-256:X25519`, `P-256`, and `X25519`).
It does not automatically retry a DNS/TLS handshake; the fallback is only context setup.
If no list is accepted, context creation raises `RuntimeError`; startup and crypto-info
report that condition clearly rather than silently leaving a hybrid offer enabled.

No `require` mode is provided because it cannot be enforced and verified for every
transport.
Reloads affect newly created DoT and DoH/1.1/2 contexts. Existing HTTP/2 and QUIC pool
entries keep their context until recycled, and DoT/DoH server listener contexts require
restart because they are created once at startup.

`SSLContext.get_groups()` and `SSLSocket.group()` are guarded. If they raise
`NotImplementedError` on an older OpenSSL build, dosev reports the capability as
unverifiable instead of classical-only.

For `pqc_mode=off`, diagnostics separately probe the client and server contexts.
DoT and DoH listeners use the shared `apply_pqc_mode()` helper, so `classical only`
is reported for a listener only after that context type is accepted; otherwise it
reports `unknown`. A successful client context probe does not by itself verify server
contexts.

`dosev --crypto-info self-test --pqc-mode off` exercises the real dosev TLS contexts.
Without `--pqc-mode`, crypto-info uses the configured `pqc_mode` if a config loads,
otherwise `auto`.

## Scope and caveats

Hybrid key exchange protects the TLS/QUIC session key only. Plain UDP/TCP DNS remains
unchanged, DNSSEC signatures remain outside this feature, and certificates remain
classically authenticated. The larger X25519MLKEM768 key share can enlarge
`ClientHello`; middleboxes or MTU assumptions that reject it may cause visible handshake
failures.

Minimum verified dependency floors are aioquic 1.9.0 and cryptography 48.0.0. aioquic
requires Python 3.10 or newer. CPython's `SSLSocket.group()` requires Python 3.15 and
OpenSSL 3.2+, while `SSLContext.get_groups()` requires Python 3.15 and OpenSSL 3.5+.
`SSLContext.set_groups()` is a Python 3.15 API; `pqc_mode=off` can therefore be tested
only with a 3.15 ssl build. Python 3.14/OpenSSL 3.5.10 was verified to send
X25519MLKEM768 by default through a raw ClientHello capture, even though no 3.14 group API exists.

Run `dosev --crypto-info` for environment diagnostics or
`dosev --crypto-info self-test` for a loopback TLS probe.
