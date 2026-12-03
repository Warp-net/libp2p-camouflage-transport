/*
Warpnet - Decentralized Social Network
Copyright (C) 2025 Vadim Filin, https://github.com/Warp-net,
<github.com.mecdy@passmail.net>

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>.

WarpNet is provided "as is" without warranty of any kind, either expressed or implied.
Use at your own risk. The maintainers shall not be liable for any damages or data loss
resulting from the use or misuse of this software.
*/
package camouflage

import (
	"crypto/tls"
	"net"
	"sync"
	"testing"

	manet "github.com/multiformats/go-multiaddr/net"
	utls "github.com/refraction-networking/utls"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type handshakeResult struct {
	client    *CamouflageConn
	server    *CamouflageConn
	clientErr error
	serverErr error
}

func newTCPPair(t *testing.T) (manet.Conn, manet.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	dialed, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	server := <-accepted
	require.NotNil(t, server)

	client, err := manet.WrapNetConn(dialed)
	require.NoError(t, err)
	srv, err := manet.WrapNetConn(server)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = client.Close()
		_ = srv.Close()
	})
	return client, srv
}

func camoHandshake(t *testing.T, cfg *CamouflageConfig) handshakeResult {
	t.Helper()
	clientRaw, serverRaw := newTCPPair(t)
	var (
		wg  sync.WaitGroup
		res handshakeResult
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		res.client, res.clientErr = NewCamouflageConn(clientRaw, true, cfg)
		if res.clientErr != nil {
			_ = clientRaw.Close()
		}
	}()
	go func() {
		defer wg.Done()
		res.server, res.serverErr = NewCamouflageConn(serverRaw, false, cfg)
		if res.serverErr != nil {
			_ = serverRaw.Close()
		}
	}()
	wg.Wait()
	return res
}

func negotiatedGroups(t *testing.T, res handshakeResult) (client utls.CurveID, server tls.CurveID) {
	t.Helper()
	require.NoError(t, res.clientErr, "client handshake")
	require.NoError(t, res.serverErr, "server handshake")
	uconn, ok := res.client.tlsConn.(*utls.UConn)
	require.True(t, ok, "client side must be uTLS")
	sconn, ok := res.server.tlsConn.(*tls.Conn)
	require.True(t, ok, "server side must be crypto/tls")
	return clientNegotiatedGroup(uconn), sconn.ConnectionState().CurveID
}

func configForFingerprint(t *testing.T, browser string) *CamouflageConfig {
	t.Helper()
	cfg, err := BuildCamouflageConfig("test.example.com", browser, defaultHandshakeTimeout)
	require.NoError(t, err)
	return cfg
}

func TestDefaultTransport_NegotiatesX25519MLKEM768(t *testing.T) {
	tpt, err := NewCamouflageTransport(nil, nil, nil)
	require.NoError(t, err)

	client, server := negotiatedGroups(t, camoHandshake(t, tpt.camoConfig))
	assert.Equal(t, utls.X25519MLKEM768, client)
	assert.Equal(t, tls.X25519MLKEM768, server)

	uconn := camoHandshake(t, tpt.camoConfig).client.tlsConn.(*utls.UConn)
	assert.Equal(t, uint16(tls.VersionTLS13), uconn.ConnectionState().Version)
}

func TestDefaultFingerprint_OffersX25519MLKEM768KeyShare(t *testing.T) {
	spec, err := utls.UTLSIdToSpec(browserToHelloID(defaultBrowserChrome))
	require.NoError(t, err)

	var groups, keyShares []utls.CurveID
	for _, ext := range spec.Extensions {
		switch e := ext.(type) {
		case *utls.SupportedCurvesExtension:
			groups = e.Curves
		case *utls.KeyShareExtension:
			for _, ks := range e.KeyShares {
				keyShares = append(keyShares, ks.Group)
			}
		}
	}
	assert.Contains(t, groups, utls.X25519MLKEM768)
	assert.Contains(t, keyShares, utls.X25519MLKEM768)
}

func TestFallbackFingerprints_NegotiateX25519MLKEM768(t *testing.T) {
	for _, browser := range []string{"", "unknown", BrowserChrome, BrowserYandex} {
		t.Run("fingerprint="+browser, func(t *testing.T) {
			client, server := negotiatedGroups(t, camoHandshake(t, configForFingerprint(t, browser)))
			assert.Equal(t, utls.X25519MLKEM768, client)
			assert.Equal(t, tls.X25519MLKEM768, server)
		})
	}
}

func TestNonPQFingerprints_StillConnect(t *testing.T) {
	for _, browser := range []string{BrowserFirefox, BrowserSafari, BrowserEdge, BrowserIOS, BrowserAndroid} {
		t.Run(browser, func(t *testing.T) {
			res := camoHandshake(t, configForFingerprint(t, browser))
			require.NoError(t, res.clientErr)
			require.NoError(t, res.serverErr)
		})
	}
}

func TestClient_RejectsServerWithoutX25519MLKEM768(t *testing.T) {
	cfg := testCamoConfig("")
	cfg.serverTLSConfig = cfg.serverTLSConfig.Clone()
	cfg.serverTLSConfig.CurvePreferences = []tls.CurveID{tls.X25519}

	clientRaw, serverRaw := newTCPPair(t)
	go func() {
		_ = tls.Server(serverRaw, cfg.serverTLSConfig).Handshake()
	}()

	_, err := NewCamouflageConn(clientRaw, true, cfg)
	require.ErrorIs(t, err, errPQDowngrade)
}

func TestServer_RejectsDowngradeWhenClientOffersX25519MLKEM768(t *testing.T) {
	cfg := testCamoConfig("")
	cfg.serverTLSConfig = cfg.serverTLSConfig.Clone()
	cfg.serverTLSConfig.CurvePreferences = []tls.CurveID{tls.X25519}

	res := camoHandshake(t, cfg)
	require.ErrorIs(t, res.serverErr, errPQDowngrade)
	require.Error(t, res.clientErr)
}

func TestServer_RejectsDowngradeUnderGODEBUGTlsmlkem0(t *testing.T) {
	t.Setenv("GODEBUG", "tlsmlkem=0")

	res := camoHandshake(t, testCamoConfig(""))
	require.ErrorIs(t, res.serverErr, errPQDowngrade)
	require.ErrorIs(t, res.clientErr, errPQDowngrade)
}
