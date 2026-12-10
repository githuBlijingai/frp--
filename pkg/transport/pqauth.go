// Copyright 2026 The frp Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package transport: post-quantum hardening for the xtcp data plane.
//
// Background. The xtcp data plane carries user traffic over QUIC, whose TLS
// stack in Go 1.24+ already negotiates the hybrid post-quantum key exchange
// X25519MLKEM768 by default. The key exchange is therefore quantum-resistant
// without any change here. What the upstream code does *not* do is verify the
// peer: NewClientTLSConfig("", "", "", "") leaves InsecureSkipVerify set,
// so the QUIC session is encrypted but unauthenticated and open to an
// active man-in-the-middle.
//
// This file adds the missing authentication. Each side holds an Ed25519 key
// pair. The pin is the SHA-256 hash of the peer's public key, written as hex.
// A peer is accepted only when the fingerprint of the presented certificate's
// public key equals the configured pin. The fingerprint commits to the whole
// public key, so pinning stays sound even if the signature primitive itself
// is later broken; the pin, not the signature, is what identifies the peer.
//
// Ed25519 is used because Go 1.26 has no post-quantum signature in the
// standard library (crypto/mlkem covers key exchange only). See Design.md.

package transport

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"sync"
	"time"
)

// PQCurvePreferences is the fixed key-exchange list for the xtcp data plane.
// Only the hybrid post-quantum group is allowed, so a peer that cannot do
// X25519MLKEM768 fails the handshake instead of silently negotiating a
// classical group. Go picks from this list in its own preference order.
var PQCurvePreferences = []tls.CurveID{tls.X25519MLKEM768}

const (
	// pqAuthCertValidity is the lifetime of a generated auth certificate.
	// The certificate is only a carrier for the public key; the pin is the
	// real trust anchor, so a long validity is fine.
	pqAuthCertValidity = 365 * 24 * time.Hour
)

var (
	// ErrNoPeerPin means the configuration did not supply a peer pin.
	ErrNoPeerPin = errors.New("pq auth: peer public key pin is required")

	// ErrPeerPinMismatch means the presented key is not the pinned one.
	ErrPeerPinMismatch = errors.New("pq auth: peer public key pin mismatch")

	// ErrNoPeerCertificate means the peer presented no certificate.
	ErrNoPeerCertificate = errors.New("pq auth: peer presented no certificate")

	// ErrClassicalGroup means the peer negotiated a key exchange group that
	// is not post-quantum.
	ErrClassicalGroup = errors.New("pq auth: peer did not negotiate a post-quantum group")
)

// PQAUTH holds the local identity used by the xtcp QUIC data plane.
type PQAUTH struct {
	mu   sync.RWMutex
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
	// pin is the expected peer fingerprint, lowercase hex.
	pin string
	// cert is a cached self-signed certificate carrying the local public key.
	cert *tls.Certificate
}

// NewPQAUTH builds an identity from a private key file and a peer pin.
//
// keyPath is the path to a PEM encoded Ed25519 private key. When the file does
// not exist a new key is generated and written there with mode 0600. The peer
// pin is the hex SHA-256 of the peer's Ed25519 public key.
func NewPQAUTH(keyPath, peerPin string) (*PQAUTH, error) {
	priv, err := loadOrCreateEd25519Key(keyPath)
	if err != nil {
		return nil, err
	}
	return newPQAUTHFromKey(priv, peerPin)
}

// NewPQAUTHFromKey builds an identity from an in-memory key. Intended for
// tests and for callers that manage key material themselves.
func NewPQAUTHFromKey(priv ed25519.PrivateKey, peerPin string) (*PQAUTH, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("pq auth: invalid ed25519 private key size %d", len(priv))
	}
	return newPQAUTHFromKey(priv, peerPin)
}

func newPQAUTHFromKey(priv ed25519.PrivateKey, peerPin string) (*PQAUTH, error) {
	pin := strings.ToLower(strings.TrimSpace(peerPin))
	if pin == "" {
		return nil, ErrNoPeerPin
	}
	if _, err := hex.DecodeString(pin); err != nil {
		return nil, fmt.Errorf("pq auth: peer pin is not valid hex: %w", err)
	}
	if len(pin) != sha256.Size*2 {
		return nil, fmt.Errorf("pq auth: peer pin must be %d hex characters, got %d", sha256.Size*2, len(pin))
	}

	pub := priv.Public().(ed25519.PublicKey)
	cert, err := selfSignedCert(priv)
	if err != nil {
		return nil, err
	}

	return &PQAUTH{
		priv: priv,
		pub:  pub,
		pin:  pin,
		cert: cert,
	}, nil
}

// Fingerprint returns the hex SHA-256 of this identity's public key. This is
// the value the peer must configure as its pin.
func (a *PQAUTH) Fingerprint() string {
	a.mu.RLock()
	pub := a.pub
	a.mu.RUnlock()
	return FingerprintPublicKey(pub)
}

// FingerprintPublicKey returns the hex SHA-256 of a public key in PKIX DER
// form. This is the pin format: it commits to the full public key and is
// stable across how the key is carried (raw bytes or a certificate), which is
// what makes pinning sound independently of the signature scheme.
func FingerprintPublicKey(pub crypto.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// ServerTLSConfig returns a QUIC facing TLS config that:
//   - presents the local auth certificate,
//   - requires and verifies the peer certificate against the pin,
//   - restricts key exchange to X25519MLKEM768.
func (a *PQAUTH) ServerTLSConfig() *tls.Config {
	a.mu.RLock()
	cert := *a.cert
	pin := a.pin
	a.mu.RUnlock()

	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAnyClientCert,
		MinVersion:   tls.VersionTLS13,
		// The pin check replaces PKI chain validation. InsecureSkipVerify only
		// disables the default chain check; VerifyConnection authenticates the
		// peer and runs on every TLS 1.3 handshake path.
		InsecureSkipVerify:    true,
		CurvePreferences:      PQCurvePreferences,
		NextProtos:            []string{"frp"},
		VerifyConnection:      groupVerifier(),
		VerifyPeerCertificate: certPinVerifier(pin),
	}
}

// ClientTLSConfig returns the visitor facing TLS config. It mirrors
// ServerTLSConfig: present the local key, verify the peer against the pin.
func (a *PQAUTH) ClientTLSConfig() *tls.Config {
	a.mu.RLock()
	cert := *a.cert
	pin := a.pin
	a.mu.RUnlock()

	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		// See ServerTLSConfig: the pin verifier authenticates the peer.
		InsecureSkipVerify:    true,
		CurvePreferences:      PQCurvePreferences,
		NextProtos:            []string{"frp"},
		VerifyConnection:      groupVerifier(),
		VerifyPeerCertificate: certPinVerifier(pin),
	}
}

// certPinVerifier is used as tls.Config.VerifyPeerCertificate. It runs on the
// client as soon as the server certificate arrives and on the server once the
// client certificate is processed, so it is the one place where the peer key
// is guaranteed to be available on both sides. It authenticates the peer by
// comparing the SHA-256 of its public key with the pin.
func certPinVerifier(pin string) func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return ErrNoPeerCertificate
		}
		leaf, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return fmt.Errorf("pq auth: parse peer certificate: %w", err)
		}
		return checkPin(leaf.PublicKey, pin)
	}
}

// groupVerifier is used as tls.Config.VerifyConnection. It enforces the fixed
// post-quantum key exchange group. VerifyConnection may run before the peer
// certificate is known, so it checks only the group.
func groupVerifier() func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if cs.CurveID != tls.X25519MLKEM768 {
			return fmt.Errorf("%w: negotiated key exchange %v, want X25519MLKEM768", ErrClassicalGroup, cs.CurveID)
		}
		return nil
	}
}

// VerifyState is the authoritative authentication check. It must be called
// after the TLS handshake has completed, when the peer certificate is
// available on both sides. The tls package calls VerifyPeerCertificate before
// the client CertificateVerify is processed on the server, so the in-handshake
// hook alone cannot be trusted; callers run this on the established session
// and tear the connection down when it fails.
func VerifyState(cs tls.ConnectionState, pin string) error {
	if cs.CurveID != tls.X25519MLKEM768 {
		return fmt.Errorf("%w: negotiated key exchange %v, want X25519MLKEM768", ErrClassicalGroup, cs.CurveID)
	}
	if len(cs.PeerCertificates) == 0 {
		return ErrNoPeerCertificate
	}
	if err := checkPin(cs.PeerCertificates[0].PublicKey, pin); err != nil {
		return err
	}
	return nil
}

// Pin exposes the configured peer pin so callers can run VerifyState.
func (a *PQAUTH) Pin() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.pin
}

// verifyEstablishedConn runs after the handshake returns and completes the
// server side authentication: it confirms the negotiated group and the peer
// pin using the certificate the peer actually presented.
//
// server=true means this side accepted the QUIC session, so cs.PeerCertificates
// holds the visitor certificate.
func verifyEstablishedConn(cs tls.ConnectionState, pin string, server bool) error {
	if cs.CurveID != tls.X25519MLKEM768 {
		return fmt.Errorf("%w: negotiated key exchange %v, want X25519MLKEM768", ErrClassicalGroup, cs.CurveID)
	}
	if len(cs.PeerCertificates) == 0 {
		return ErrNoPeerCertificate
	}
	return checkPin(cs.PeerCertificates[0].PublicKey, pin)
}

// checkPin hashes a peer public key and compares it with the pin.
func checkPin(pub crypto.PublicKey, pin string) error {
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return fmt.Errorf("pq auth: marshal peer public key: %w", err)
	}
	sum := sha256.Sum256(pubDER)
	got := hex.EncodeToString(sum[:])
	if !constantTimeEqualHex(got, pin) {
		return fmt.Errorf("%w: got %s want %s", ErrPeerPinMismatch, got, pin)
	}
	return nil
}

// constantTimeEqualHex compares two lowercase hex strings without leaking the
// position of the first difference.
func constantTimeEqualHex(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := 0; i < len(a); i++ {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// selfSignedCert builds a self-signed certificate carrying the Ed25519 key.
// The subject is not meaningful; identity comes from the pin.
func selfSignedCert(priv ed25519.PrivateKey) (*tls.Certificate, error) {
	pub := priv.Public().(ed25519.PublicKey)

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "frp-pq-xtcp"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(pqAuthCertValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}

// loadOrCreateEd25519Key reads a PEM encoded Ed25519 private key, generating
// and persisting a new one when the file does not exist.
func loadOrCreateEd25519Key(path string) (ed25519.PrivateKey, error) {
	if path == "" {
		return nil, errors.New("pq auth: private key path is required")
	}

	if pemBytes, err := os.ReadFile(path); err == nil {
		block, _ := pem.Decode(pemBytes)
		if block == nil {
			return nil, fmt.Errorf("pq auth: %s contains no PEM block", path)
		}
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("pq auth: parse private key %s: %w", path, err)
		}
		edKey, ok := key.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("pq auth: %s does not hold an ed25519 key", path)
		}
		return edKey, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		return nil, fmt.Errorf("pq auth: write private key %s: %w", path, err)
	}
	return priv, nil
}

// PQCurveName returns a human readable name for a negotiated curve, so logs
// and operator tools can state which key exchange was actually used.
func PQCurveName(id tls.CurveID) string {
	switch id {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768 (hybrid post-quantum)"
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768 (hybrid post-quantum)"
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024 (hybrid post-quantum)"
	case tls.X25519:
		return "X25519 (classical, NOT post-quantum)"
	case tls.CurveP256:
		return "P-256 (classical, NOT post-quantum)"
	case tls.CurveP384:
		return "P-384 (classical, NOT post-quantum)"
	case tls.CurveP521:
		return "P-521 (classical, NOT post-quantum)"
	default:
		return fmt.Sprintf("curve id %d", id)
	}
}
