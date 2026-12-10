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

package transport

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func genKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return priv
}

// pair builds two identities that pin each other.
func pair(t *testing.T) (server, client *PQAUTH) {
	t.Helper()
	privS := genKey(t)
	privC := genKey(t)

	tmpS, err := NewPQAUTHFromKey(privS, "0000000000000000000000000000000000000000000000000000000000000000")
	require.NoError(t, err)
	tmpC, err := NewPQAUTHFromKey(privC, "0000000000000000000000000000000000000000000000000000000000000000")
	require.NoError(t, err)

	server, err = NewPQAUTHFromKey(privS, tmpC.Fingerprint())
	require.NoError(t, err)
	client, err = NewPQAUTHFromKey(privC, tmpS.Fingerprint())
	require.NoError(t, err)
	return server, client
}

// handshakeResult runs one handshake and reports the client side error.
func handshakeResult(t *testing.T, serverCfg, clientCfg *tls.Config) error {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverCfg)
	require.NoError(t, err)
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if tc, ok := conn.(*tls.Conn); ok {
			_ = tc.Handshake()
		}
	}()

	conn, err := tls.Dial("tcp", ln.Addr().String(), clientCfg)
	if err == nil {
		conn.Close()
	}
	<-done
	return err
}

// TestPQAuthPinnedPairSucceeds is the happy path: mutual pinning completes
// and the negotiated group is the post-quantum hybrid.
func TestPQAuthPinnedPairSucceeds(t *testing.T) {
	server, client := pair(t)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", server.ServerTLSConfig())
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			_ = c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()

	conn, err := tls.Dial("tcp", ln.Addr().String(), client.ClientTLSConfig())
	require.NoError(t, err)
	defer conn.Close()

	st := conn.ConnectionState()
	require.Equal(t, tls.X25519MLKEM768, st.CurveID, "must negotiate the post-quantum group")
	require.Equal(t, uint16(tls.VersionTLS13), st.Version)
}

// TestPQAuthCurveOnlyPQC asserts the config refuses non post-quantum groups.
func TestPQAuthCurveOnlyPQC(t *testing.T) {
	server, client := pair(t)
	require.Equal(t, []tls.CurveID{tls.X25519MLKEM768}, client.ClientTLSConfig().CurvePreferences)

	// A classic-only peer must not be able to complete the handshake.
	classic := client.ClientTLSConfig()
	classic.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	err := handshakeResult(t, server.ServerTLSConfig(), classic)
	require.Error(t, err, "a classic-only client must be rejected")
}

// TestPQAuthWrongServerPinRejected proves the visitor rejects an impostor.
// This is the threat that the upstream InsecureSkipVerify left open.
func TestPQAuthWrongServerPinRejected(t *testing.T) {
	server, _ := pair(t)

	// Attacker with a fresh key, client with a wrong-but-valid-format pin.
	attacker, err := NewPQAUTHFromKey(genKey(t), "a"+strings.Repeat("0", 63))
	require.NoError(t, err)
	victim, err := NewPQAUTHFromKey(genKey(t), attacker.Fingerprint())
	require.NoError(t, err)

	err = handshakeResult(t, server.ServerTLSConfig(), victim.ClientTLSConfig())
	require.Error(t, err, "impostor server must be rejected by the visitor pin")
}

// TestPQAuthWrongClientPinRejected proves the proxier rejects an impostor.
func TestPQAuthWrongClientPinRejected(t *testing.T) {
	_, client := pair(t)

	impostor, err := NewPQAUTHFromKey(genKey(t), "a"+strings.Repeat("0", 63))
	require.NoError(t, err)

	err = handshakeResult(t, impostor.ServerTLSConfig(), client.ClientTLSConfig())
	require.Error(t, err, "impostor visitor must be rejected by the proxier pin")
}

// TestPQAuthAnonClientRejected models the real server call site: the
// handshake itself completes (TLS 1.3 cannot fail it that way), then
// VerifyState runs on the established session and rejects the peer.
func TestPQAuthAnonClientRejected(t *testing.T) {
	server, _ := pair(t)
	anonCert, err := selfSignedCert(genKey(t))
	require.NoError(t, err)

	anon := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   PQCurvePreferences,
		InsecureSkipVerify: true,
		Certificates:       []tls.Certificate{*anonCert},
	}

	// The handshake may succeed; authentication happens afterwards.
	ln, err := tls.Listen("tcp", "127.0.0.1:0", server.ServerTLSConfig())
	require.NoError(t, err)
	defer ln.Close()

	srvErr := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			srvErr <- err
			return
		}
		defer c.Close()
		tc, ok := c.(*tls.Conn)
		if !ok {
			srvErr <- errors.New("not a tls conn")
			return
		}
		hErr := tc.Handshake()
		if hErr != nil {
			srvErr <- hErr
			return
		}
		// Handshake succeeded: the post-handshake check must reject.
		srvErr <- VerifyState(tc.ConnectionState(), server.Pin())
	}()

	conn, dialErr := tls.Dial("tcp", ln.Addr().String(), anon)
	if dialErr == nil {
		conn.Close()
	}

	select {
	case err := <-srvErr:
		require.Error(t, err, "an unpinned peer must never pass a pinned proxier")
	case <-time.After(3 * time.Second):
		t.Fatal("server hung")
	}
}

func TestNewPQAUTHValidation(t *testing.T) {
	priv := genKey(t)

	_, err := NewPQAUTHFromKey(priv, "")
	require.ErrorIs(t, err, ErrNoPeerPin)

	_, err = NewPQAUTHFromKey(priv, "zzzz")
	require.Error(t, err)

	_, err = NewPQAUTHFromKey(priv, "abcd")
	require.Error(t, err)

	_, err = NewPQAUTHFromKey(ed25519.PrivateKey{1, 2, 3}, "aa")
	require.Error(t, err)
}

// TestPQAUTHKeyPersistence checks the key file is created once and reused.
func TestPQAUTHKeyPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pq.key")
	pin := "5555555555555555555555555555555555555555555555555555555555555555"

	first, err := NewPQAUTH(path, pin)
	require.NoError(t, err)
	second, err := NewPQAUTH(path, pin)
	require.NoError(t, err)

	require.Equal(t, first.Fingerprint(), second.Fingerprint())
}

func TestCertPinVerifier(t *testing.T) {
	_, client := pair(t)

	// No certificate presented.
	require.ErrorIs(t, certPinVerifier(client.Fingerprint())(nil, nil), ErrNoPeerCertificate)

	// Wrong pin.
	cert, err := selfSignedCert(client.priv)
	require.NoError(t, err)
	err = certPinVerifier("a"+strings.Repeat("0", 63))(cert.Certificate, nil)
	require.ErrorIs(t, err, ErrPeerPinMismatch)

	// Correct pin.
	require.NoError(t, certPinVerifier(client.Fingerprint())(cert.Certificate, nil))
}

func TestGroupVerifier(t *testing.T) {
	require.NoError(t, groupVerifier()(tls.ConnectionState{CurveID: tls.X25519MLKEM768}))
	require.ErrorIs(t, groupVerifier()(tls.ConnectionState{CurveID: tls.X25519}), ErrClassicalGroup)
	require.ErrorIs(t, groupVerifier()(tls.ConnectionState{CurveID: tls.CurveP256}), ErrClassicalGroup)
}

func TestConstantTimeEqualHex(t *testing.T) {
	require.True(t, constantTimeEqualHex("abcd", "abcd"))
	require.False(t, constantTimeEqualHex("abcd", "abce"))
	require.False(t, constantTimeEqualHex("abcd", "abcde"))
}

var _ = net.Dial
