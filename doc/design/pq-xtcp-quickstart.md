# Post-quantum xtcp: quick start

How to build this fork and run an authenticated xtcp tunnel. For the design
rationale and threat model, see [pq-xtcp-auth.md](pq-xtcp-auth.md).

---

## 1. Requirements

| Item | Version | Why |
| --- | --- | --- |
| Go | **1.26.0 or newer** | `go.mod` requires it; post-quantum key exchange needs 1.24+ |
| OS | Linux, macOS, Windows | Ed25519 and TLS 1.3 are portable |

Check your toolchain:

```bash
go version
# go version go1.26.0 linux/amd64
```

The TLS stack negotiates `X25519MLKEM768` by default from Go 1.24 on. Verify
it yourself rather than trusting this document:

```bash
go run - <<'EOF'
package main
import ("crypto/tls";"fmt")
func main(){ fmt.Println(tls.X25519MLKEM768) }
EOF
```

---

## 2. Build

### 2.1 The web dashboards block a plain build

`web/frpc` and `web/frps` embed a compiled frontend via `//go:embed dist`.
That directory only exists after `make web`, which needs Node.js. If you do not
need the dashboard, build with the `noweb` tag. **This is the recommended path
for the hardened binaries.**

### 2.2 Build both binaries (no frontend)

```bash
git clone https://github.com/githuBlijingai/frp--.git
cd frp--
git checkout feature/pq-xtcp-auth

# Post-quantum authenticated frps (control plane; unchanged crypto, but
# required on the server side of the tunnel)
go build -tags noweb -o bin/frps ./cmd/frps

# Post-quantum authenticated frpc (proxier and visitor)
go build -tags noweb -o bin/frpc ./cmd/frpc

./bin/frpc --version
```

Verified output on Go 1.26.0: `0.72.0`.

### 2.3 Build with the dashboard (optional)

Needs Node.js 18+ and pnpm:

```bash
make web          # builds web/frps and web/frpc dist bundles
go build -o bin/frps ./cmd/frps
go build -o bin/frpc ./cmd/frpc
```

### 2.4 Cross-compilation

```bash
GOOS=linux   GOARCH=amd64 go build -tags noweb -o bin/frpc-linux-amd64   ./cmd/frpc
GOOS=linux   GOARCH=arm64 go build -tags noweb -o bin/frpc-linux-arm64   ./cmd/frpc
GOOS=darwin  GOARCH=arm64 go build -tags noweb -o bin/frpc-darwin-arm64  ./cmd/frpc
GOOS=windows GOARCH=amd64 go build -tags noweb -o bin/frpc-windows.exe   ./cmd/frpc
```

### 2.5 Run the tests

```bash
go test -tags noweb ./pkg/transport/ ./pkg/config/...
```

`pkg/transport` holds the authentication tests, including impostor rejection.

---

## 3. Concepts

Two independent properties are in play. Keep them separate:

* **Confidentiality** — the bytes on the wire are ciphertext, and the key
  exchange is `X25519MLKEM768` so recorded traffic resists a future quantum
  computer. This is on by default; no configuration needed.
* **Authentication** — you know *who* is on the other end. Upstream does not
  do this at all. `pqAuth` adds it by pinning the peer's public key.

`pqAuth` supplies authentication. It does not turn encryption on; encryption
was already there.

---

## 4. Configuration

### 4.1 Generate two key pairs

Each side needs its own key. Generate them on the machines that will use them:

```bash
# On the proxier host
openssl genpkey -algorithm ed25519 -out /etc/frp/pq/demo.key
chmod 600 /etc/frp/pq/demo.key

# On the visitor host
openssl genpkey -algorithm ed25519 -out /etc/frp/pq/demo-visitor.key
chmod 600 /etc/frp/pq/demo-visitor.key
```

If the file is missing at startup, frpc generates one itself and writes it with
mode 0600. Generating with `openssl` is preferred because you control the path
and permissions.

### 4.2 Compute the fingerprints

```bash
openssl pkey -in /etc/frp/pq/demo.key -pubout -outform DER | sha256sum
# 1d72a7f507d56daf85d3b6e6626cfc9634427bf58f52a7e9adc560fafd8b0582  -
```

That 64-character hex string is the fingerprint (`pin`). Everything from `-`
onwards is not part of it.

### 4.3 Exchange fingerprints out of band

Give the visitor host the proxier's fingerprint and vice versa, over a channel
you already trust (SSH, a signed message, a password manager). This one step is
the entire trust anchor. After it, no further secret exchange is needed.

> If you swap fingerprints by copy-paste, read them back and compare at least
> the first and last 8 characters. A truncated or mistyped pin fails closed
> (connections are refused), but a *swapped* pair fails confusingly.

### 4.4 Proxier config

`frpc.toml` on the machine that owns the service:

```toml
serverAddr = "203.0.113.10"
serverPort = 7000
auth.method = "token"
auth.token  = "${FRP_TOKEN}"

[[proxies]]
name       = "demo"
type       = "xtcp"
secretKey  = "${FRP_HOLE_PUNCH_SECRET}"
localIP    = "127.0.0.1"
localPort  = 8080

[proxies.pqAuth]
keyFile = "/etc/frp/pq/demo.key"
peerPin = "8729d75eefe6b461aa3fdaf02ffd2744f54167862315b3f2cfc8a5c50d439a8a"
```

### 4.5 Visitor config

`frpc-visitor.toml` on the machine that connects:

```toml
serverAddr = "203.0.113.10"
serverPort = 7000
auth.method = "token"
auth.token  = "${FRP_TOKEN}"

[[visitors]]
name       = "demo-visitor"
type       = "xtcp"
serverName = "demo"
secretKey  = "${FRP_HOLE_PUNCH_SECRET}"
bindAddr   = "127.0.0.1"
bindPort   = 9000
protocol   = "quic"          # REQUIRED when pqAuth is set

[visitors.pqAuth]
keyFile = "/etc/frp/pq/demo-visitor.key"
peerPin = "ceace0519f09e6d3b763695b679e7052e55cead8a482b25bec4f6d1ced6832ae"
```

Now `curl http://127.0.0.1:9000` on the visitor host reaches port 8080 on the
proxier host.

### 4.6 Field reference

#### `pqAuth` (on both `[[proxies]]` and `[[visitors]]`)

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `keyFile` | string | yes | Path to the PEM Ed25519 private key. Created with mode 0600 if absent. Its fingerprint is what the peer pins. |
| `peerPin` | string | yes | 64 hex chars: SHA-256 of the peer's public key in PKIX DER form. `openssl pkey ... -pubout -outform DER \| sha256sum`. |

Validation rejects: empty block, missing fields, non-hex pin, pin of wrong
length.

#### `pqcOnFailure` (visitor only)

| Value | Behaviour |
| --- | --- |
| *(unset)* or `"strict"` | **Default.** Refuse the connection when the authenticated tunnel cannot be established. Nothing is relayed. |
| `"relay"` | Fall back to `fallbackTo` and log a `SECURITY DOWNGRADE` warning for every affected connection. Requires `fallbackTo`. |

The relayed path is **not** end-to-end authenticated — frps sees that traffic.
`strict` is the default so that a downgrade can never happen silently.

---

## 5. Verifying a deployment

### 5.1 Confirm the pin is loaded

Start the proxier and look for:

```
[demo] pq auth enabled, local fingerprint ceace0519f09e6d3b763695b679e7052e55cead8a482b25bec4f6d1ced6832ae
```

This must equal the pin configured on the visitor.

### 5.2 Confirm a working tunnel

```bash
curl -v http://127.0.0.1:9000
```

### 5.3 Confirm authentication actually blocks impostors

The valuable test is the negative one. Temporarily set a wrong pin on the
visitor (64 `a`s) and retry:

```bash
curl -m 5 http://127.0.0.1:9000    # should fail
```

The visitor log must show:

```
pq auth: peer public key pin mismatch: got ceace0519... want aaaa...
```

If it *succeeds*, authentication is not active — stop and investigate.

---

## 6. Operations

### 6.1 Rotating a key

1. Generate a new key on the host being rotated.
2. Compute its fingerprint.
3. Update `peerPin` on the *other* side. Keep the old key file in place.
4. Restart the *other* side first, then the rotated side.

Between steps 3 and 4 the tunnel is down by design — pins are strict. Plan a
maintenance window.

### 6.2 What pins do not protect against

Pinning authenticates the network peer, not the endpoint. If an attacker
obtains the key file, they are indistinguishable from the legitimate peer.
Protect it:

```bash
chmod 600 /etc/frp/pq/*.key
chown frp:frp /etc/frp/pq/*.key
```

Restrict access to `/etc/frp/pq` to the frpc user only.

### 6.3 Firewall notes

Successful punch-through depends on NAT behaviour. Cone NAT (most home and
office networks) works; symmetric NAT and strict corporate firewalls usually do
not. When it fails, the tunnel does not come up — with `strict` the connection
is refused, with `relay` it degrades loudly.

---

## 7. Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `pqAuth.peerPin must be hex` | Pin copied with a trailing filename or `-` from `sha256sum` | Use exactly the 64 hex chars |
| `pq auth: peer public key pin mismatch: got X want Y` | Peer key changed, or pins were swapped | Compare `got` with the peer's logged fingerprint |
| `pqAuth requires protocol "quic"` | Visitor still on `protocol = "kcp"` | Set `protocol = "quic"`; kcp is plaintext and refused |
| `pqcOnFailure "relay" requires fallbackTo` | Policy set without a relay target | Add `fallbackTo`, or drop the policy |
| `open tunnel error: ...` on every connection | Hole punching failing (symmetric NAT) | Expected; use `relay` if degradation is acceptable |
| Build fails: `pattern dist: no matching files` | Missing `noweb` tag | `go build -tags noweb ...` |
| Tunnel works but pins differ | Pin configured but not enforced | Check `peerPin` is set on **both** sides |

---

## 8. Compatibility

* **With upstream frp**: not compatible when `pqAuth` is used. An upstream
  frpc presents no Ed25519 certificate and cannot satisfy a pin.
* **Without `pqAuth`**: behaves exactly like upstream, including the
  unauthenticated data plane. The hardening is strictly opt-in.
* **Mixed versions**: proxier and visitor must both run this fork.
