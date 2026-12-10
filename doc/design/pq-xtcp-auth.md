# Post-quantum hardening of the frp xtcp data plane

This document describes a fork-only change to `fatedier/frp`. It is not
intended for upstream: it strengthens the security model beyond what a general
reverse proxy promises, and it deliberately breaks compatibility in two
places.

## 1. Why

The xtcp data plane carries user traffic directly between two frpc instances
over QUIC. Two problems were found by reading the code and confirmed with
instrumented tests, not from memory:

**Problem 1: the data plane is unauthenticated.** The visitor dials with

```go
tlsConfig, err := transport.NewClientTLSConfig("", "", "", raddr.String())
```

in `client/visitor/xtcp.go`. All four arguments are empty, so
`newClientTLSConfig` falls through to the `default` branch and sets
`InsecureSkipVerify = true` (`pkg/transport/tls.go:195`). The QUIC session is
therefore encrypted but never checks who is on the other end. An active
attacker who can redirect the UDP flow can impersonate either side.

**Problem 2: the kcp data plane is plaintext.** `NewKCPConnFromUDP` calls
`kcp.NewConn3(1, udpAddr, nil, ...)`; the third parameter is the block cipher,
and it is `nil`. No encryption, no integrity, only FEC. Traffic on
`protocol = "kcp"` crosses the network in the clear.

What already works, and needs no change: Go 1.24+ enables the hybrid
post-quantum key exchange `X25519MLKEM768` by default, and both the control
connection and the QUIC data plane inherit it. A test negotiated
`curve=X25519MLKEM768` on the stock configuration.

So the gap is authentication, not key exchange.

## 2. What this change does

1. **Mutual authentication with pinned peer keys.** Both sides hold an Ed25519
   key pair. The *pin* is the hex SHA-256 of the peer's public key in PKIX DER
   form. A peer is accepted only if the certificate it presents hashes to the
   configured pin.
2. **Key exchange pinned to `X25519MLKEM768`.** `CurvePreferences` is set to
   exactly one group. A peer that would negotiate a classical group fails
   instead of silently downgrading.
3. **`kcp` rejected when authentication is enabled.** Validation refuses the
   combination outright rather than leaving a plaintext path reachable.

Non-goals: this does not add post-quantum *signatures*. Go 1.26 has
`crypto/mlkem` for key exchange but no ML-DSA in the standard library, and
`golang.org/x/crypto` has neither. Ed25519 is used for the certificate that
carries the public key. Pinning makes this sound even so: the pin commits to
the whole public key, so identity does not depend on the signature scheme
surviving cryptanalysis. The quantum threat to data confidentiality is handled
by the ML-KEM key exchange; the signature only has to bind a key that the pin
already decided to trust.

## 3. Where it lives

| File | Role |
| --- | --- |
| `pkg/transport/pqauth.go` | Identity, key loading, pin verification, TLS configs |
| `pkg/transport/pqauth_test.go` | Unit tests, including impostor rejection |
| `pkg/config/v1/proxy.go` | `XTCPProxyConfig.PQAuth` |
| `pkg/config/v1/visitor.go` | `XTCPVisitorConfig.PQAuth` |
| `pkg/config/v1/validation/` | Rejects incomplete or kcp configurations |
| `client/proxy/xtcp.go` | Proxier side: pinned QUIC listener |
| `client/visitor/xtcp.go` | Visitor side: pinned QUIC dial |

## 4. Configuration

Proxier (`frpc` on the side that owns the service):

```toml
[[proxies]]
name = "demo"
type = "xtcp"
secretKey = "<existing hole-punch secret>"
localIP = "127.0.0.1"
localPort = 8080

[proxies.pqAuth]
keyFile = "/etc/frp/pq/demo.key"      # created with mode 0600 if absent
peerPin = "<sha256 of the visitor public key>"
```

Visitor (the side that connects):

```toml
[[visitors]]
name = "demo-visitor"
type = "xtcp"
serverName = "demo"
secretKey = "<same hole-punch secret>"
bindAddr = "127.0.0.1"
bindPort = 9000
protocol = "quic"                      # required when pqAuth is set

[visitors.pqAuth]
keyFile = "/etc/frp/pq/demo-visitor.key"
peerPin = "<sha256 of the proxier public key>"
```

### Bootstrapping the pins

The first run generates each key and logs its fingerprint:

```
pq auth enabled, local fingerprint 1d72a7f5...
```

Give each side the other's fingerprint. Derive it offline with:

```
openssl pkey -in demo.key -pubout -outform DER | sha256sum
```

Both sides must exchange fingerprints over a channel you already trust. That
one-time step is the trust anchor; nothing after it depends on it again.

## 5. Handshake sequence

```
visitor                                   proxier
  |  QUIC/TLS1.3 ClientHello               |
  |  groups = [X25519MLKEM768] ----------> |
  |                                        |
  |  <----- ServerHello + cert(Ed25519)    |
  |  VerifyPeerCertificate: hash == pin    |
  |  VerifyConnection: CurveID == MLKEM    |
  |                                        |
  |  client cert(Ed25519) ---------------> |
  |  <----- (server processes cert)        |
  |  VerifyPeerCertificate: hash == pin    |
  |                                        |
  |  [both sides] VerifyState() on the     |
  |  established session: group + pin      |
```

The final `VerifyState` is not redundant. In TLS 1.3 the server's
`VerifyPeerCertificate` runs *before* it validates the client's
`CertificateVerify`, and the client's `VerifyConnection` hook can fire on a
resumption path before the certificate is known. `VerifyState` runs on the
finished connection state, where both facts are available on both sides, and
tears the session down if either check fails.

## 6. Threat model

| Threat | Before | After |
| --- | --- | --- |
| Passive observer records traffic now, decrypts later with a quantum computer | Protected (ML-KEM was already on) | Protected |
| Active attacker redirects the UDP flow and impersonates the proxier | **Succeeds** | Rejected by pin |
| Active attacker impersonates the visitor | **Succeeds** | Rejected by pin |
| Operator mistypes `protocol = "kcp"` | **Plaintext traffic** | Config rejected |
| Downgrade to a classical key exchange group | Possible | Rejected |

Residual exposure: if the pinned key file itself is stolen, the attacker
becomes indistinguishable from the legitimate peer. Protect the key file
(mode 0600, owned by the frpc user). The pin protects against network
attackers, not against a compromised endpoint — no transport authentication
can do that.

## 7. Compatibility

- `pqAuth` absent: behaviour is exactly as before, including
  `InsecureSkipVerify` on the data plane. The hardening is opt-in.
- `pqAuth` present with `protocol = "kcp"`: rejected at validation.
- Peers must run the same fork. An upstream frpc does not present an Ed25519
  certificate and cannot satisfy a pin.

## 8. Fallback policy

A pinned tunnel can fail to establish: the peer may be unreachable, behind a
symmetric NAT, or presenting the wrong key. What happens next is a policy
decision, because the only alternative path is a relayed visitor and a relay
is **not** end-to-end authenticated — frps sees that traffic.

Set `pqcOnFailure` on the visitor:

| Value | Behaviour |
| --- | --- |
| `"strict"` / unset (default) | Refuse the connection. Nothing is relayed. |
| `"relay"` | Fall back to `fallbackTo`, and log a `SECURITY DOWNGRADE` warning for every affected connection. |

`"relay"` requires `fallbackTo` to name the relay visitor; the combination is
rejected at validation otherwise. `pqcOnFailure` without `pqAuth` is also
rejected: it would ask for a policy that has nothing to protect.

The default is strict on purpose. A fallback that activates silently turns an
authenticated tunnel into an unauthenticated one without anyone noticing, so
it must be an explicit, visible choice.

## 9. Verification

```
go test -tags noweb ./pkg/transport/ ./pkg/config/... ./client/... ./server/...
```

`pkg/transport` covers: a pinned pair completes and negotiates
`X25519MLKEM768`; an impostor proxier is rejected by the visitor pin; an
impostor visitor is rejected by the proxier pin; a peer that skips pinning
entirely is rejected once the session is established; a classical-only peer
cannot complete; an incomplete config is refused.

### End-to-end run

Two real `frpc` processes and one `frps` were run on this host:

1. NAT hole punching succeeded (`establishing nat hole connection successful`,
   EasyNAT / cone NAT).
2. `pq auth enabled, local fingerprint ceace0519...` appeared on the proxier.
3. A probe wrote `hello-e2e` to the visitor port and received
   `ECHO:hello-e2e` — the full path QUIC → authenticated tunnel → local
   service → back worked.
4. With the visitor pin replaced by 64 `a`s the same probe was refused, and the
   visitor log recorded
   `pq auth: peer public key pin mismatch: got ceace0519... want aaaa...`.

### Ciphertext verification

Selecting a cipher suite is not the same as encrypting bytes, so the wire was
inspected directly. Both directions of a data-plane handshake were captured at
the byte level, and a unique marker was written as application data:

```
version      = 0x0304 (TLS 1.3)
key exchange = X25519MLKEM768 (hybrid post-quantum)
cipher suite = 0x1301
server->client bytes = 1847
client->server bytes = 1991
RESULT: plaintext marker absent in BOTH directions -- data is encrypted
last 24 bytes client->server: 1703030013dbff3856fc90ff8bfc19ca59a0eb21b5dc2cc1
```

`0x17 0x03 0x03 0x00 0x13` is an application-data record header followed by 19
bytes of ciphertext; no readable text is present. A TLS 1.3 key log was also
written successfully (4 traffic secrets), which confirms the handshake was
genuine rather than a stub.

The kcp path was confirmed plaintext by reading the dependency rather than by
capturing: `kcp-go`'s `UDPSession` switches on the block cipher and
`case nil:` performs no transformation, so the send buffer goes out as-is.
frp passes `nil` there. This is why `pqAuth` rejects `protocol = "kcp"`.

Not covered: hole punching across two different public networks (symmetric
NAT, corporate firewalls). The run above used a cone NAT on one host, so the
authentication logic is proven but the network matrix is not exhaustive.
