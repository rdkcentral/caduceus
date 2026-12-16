// SPDX-FileCopyrightText: 2026 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/rdkcentral/arrange/arrangetls"
	"github.com/rdkcentral/touchstone"
	"github.com/rdkcentral/touchstone/touchhttp"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestTouchHTTPConfigMapsErrorHandling(t *testing.T) {
	tests := []struct {
		name     string
		mode     promhttp.HandlerErrorHandling
		expected string
	}{
		{name: "default", mode: promhttp.HTTPErrorOnError, expected: touchhttp.HTTPErrorOnError},
		{name: "continue", mode: promhttp.ContinueOnError, expected: touchhttp.ContinueOnError},
		{name: "panic", mode: promhttp.PanicOnError, expected: touchhttp.PanicOnError},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config, err := touchHTTPConfig(metricServerSettings{
				HandlerOptions: promhttp.HandlerOpts{ErrorHandling: test.mode},
			})
			require.NoError(t, err)
			require.Equal(t, test.expected, config.ErrorHandling)
		})
	}

	_, err := touchHTTPConfig(metricServerSettings{
		HandlerOptions: promhttp.HandlerOpts{ErrorHandling: promhttp.HandlerErrorHandling(99)},
	})
	require.Error(t, err)
}

func TestBasicServerConfigPreservesClientCA(t *testing.T) {
	config, _, err := basicServerConfig(basicServerSettings{
		Address:          "127.0.0.1:0",
		CertificateFile:  []string{"server.pem"},
		KeyFile:          []string{"server-key.pem"},
		ClientCACertFile: "client-ca.pem",
	}, nil, zap.NewNop())
	require.NoError(t, err)
	require.Equal(t, arrangetls.ExternalCertPool{"client-ca.pem"}, config.TLS.ClientCAs)
}

func TestArrangeServerAppServesTouchstoneMetrics(t *testing.T) {
	config := touchstone.Config{DefaultNamespace: "test"}
	gatherer, registerer, err := touchstone.New(config)
	require.NoError(t, err)
	factory := touchstone.NewFactory(config, zap.NewNop(), registerer)
	counter, err := factory.NewCounter(prometheus.CounterOpts{
		Name: "arranged_test_metric",
		Help: "A test counter.",
	})
	require.NoError(t, err)
	counter.Inc()

	probe, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address := probe.Addr().String()
	require.NoError(t, probe.Close())
	healthAddress := reserveTestAddress(t)

	webPA := &webpaConfig{
		ApplicationName: "caduceus",
		Primary: basicServerSettings{
			Name:    "caduceus.primary",
			Address: "127.0.0.1:0",
		},
		Health: healthServerSettings{
			Name:    "caduceus.health",
			Address: healthAddress,
		},
		Metric: metricServerSettings{
			Name:    "caduceus.metrics",
			Address: address,
		},
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	app, err := newArrangeServerApp(zap.NewNop(), webPA, handler, factory, registerer, gatherer)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, app.Start(ctx))
	defer func() {
		require.NoError(t, app.Stop(ctx))
	}()

	response, err := http.Get("http://" + address + "/metrics")
	require.NoError(t, err)
	defer response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode)
	require.Equal(t, defaultBuild, response.Header.Get("X-Caduceus-Build"))
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	require.Contains(t, string(body), "test_arranged_test_metric 1")

	response, err = http.Get("http://" + healthAddress + "/health")
	require.NoError(t, err)
	defer response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode)
	body, err = io.ReadAll(response.Body)
	require.NoError(t, err)
	require.Contains(t, string(body), `"status":"good"`)
}

func TestArrangeServersRequireTrustedClientCertificatesAndRunPeerVerification(t *testing.T) {
	trustedCA, trustedCAKey, trustedCAPEM := createTestCA(t, "trusted client CA")
	untrustedCA, untrustedCAKey, _ := createTestCA(t, "untrusted client CA")
	serverCertificate, serverKey, _ := createTestCertificate(t, trustedCA, trustedCAKey, "server", true)
	_, _, acceptedClient := createTestCertificate(t, trustedCA, trustedCAKey, "accepted-client", false)
	_, _, rejectedClient := createTestCertificate(t, trustedCA, trustedCAKey, "rejected-client", false)
	_, _, untrustedClient := createTestCertificate(t, untrustedCA, untrustedCAKey, "untrusted-client", false)

	tempDir := t.TempDir()
	serverCertificatePath := writeTestFile(t, tempDir, "server.pem", serverCertificate)
	serverKeyPath := writeTestFile(t, tempDir, "server-key.pem", serverKey)
	clientCAPath := writeTestFile(t, tempDir, "client-ca.pem", trustedCAPEM)
	primaryAddress := reserveTestAddress(t)
	alternateAddress := reserveTestAddress(t)

	var primaryPeerVerifications atomic.Int32
	var alternatePeerVerifications atomic.Int32
	peerVerifier := func(counter *atomic.Int32) func([][]byte, [][]*x509.Certificate) error {
		return func(_ [][]byte, verifiedChains [][]*x509.Certificate) error {
			counter.Add(1)
			if len(verifiedChains) == 0 || len(verifiedChains[0]) == 0 {
				return errors.New("client certificate has no verified chain")
			}
			if verifiedChains[0][0].Subject.CommonName == "rejected-client" {
				return errors.New("client certificate rejected by peer verifier")
			}
			return nil
		}
	}
	webPA := &webpaConfig{
		ApplicationName: "caduceus",
		Primary: basicServerSettings{
			Name:             "caduceus.primary",
			Address:          primaryAddress,
			CertificateFile:  []string{serverCertificatePath},
			KeyFile:          []string{serverKeyPath},
			ClientCACertFile: clientCAPath,
			PeerVerifyFunc:   peerVerifier(&primaryPeerVerifications),
		},
		Alternate: basicServerSettings{
			Name:             "caduceus.alternate",
			Address:          alternateAddress,
			CertificateFile:  []string{serverCertificatePath},
			KeyFile:          []string{serverKeyPath},
			ClientCACertFile: clientCAPath,
			PeerVerifyFunc:   peerVerifier(&alternatePeerVerifications),
		},
	}

	var handlerRequests atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		handlerRequests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	touchstoneConfig := touchstone.Config{DefaultNamespace: "tls_test"}
	gatherer, registerer, err := touchstone.New(touchstoneConfig)
	require.NoError(t, err)
	factory := touchstone.NewFactory(touchstoneConfig, zap.NewNop(), registerer)
	app, err := newArrangeServerApp(zap.NewNop(), webPA, handler, factory, registerer, gatherer)
	require.NoError(t, err)

	rootCAs := x509.NewCertPool()
	require.True(t, rootCAs.AppendCertsFromPEM(trustedCAPEM))
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	require.NoError(t, app.Start(ctx))
	defer func() {
		require.NoError(t, app.Stop(ctx))
	}()

	servers := []struct {
		name    string
		address string
	}{
		{name: "primary", address: primaryAddress},
		{name: "alternate", address: alternateAddress},
	}
	clients := []struct {
		name        string
		certificate *tls.Certificate
		wantSuccess bool
	}{
		{name: "trusted certificate", certificate: &acceptedClient, wantSuccess: true},
		{name: "untrusted certificate", certificate: &untrustedClient},
		{name: "missing certificate"},
		{name: "peer verifier rejection", certificate: &rejectedClient},
	}
	for _, arrangedServer := range servers {
		for _, clientCase := range clients {
			t.Run(arrangedServer.name+"/"+clientCase.name, func(t *testing.T) {
				tlsConfig := &tls.Config{
					RootCAs:    rootCAs,
					MinVersion: tls.VersionTLS12,
				}
				if clientCase.certificate != nil {
					tlsConfig.Certificates = []tls.Certificate{*clientCase.certificate}
				}
				httpClient := &http.Client{
					Timeout: 3 * time.Second,
					Transport: &http.Transport{
						TLSClientConfig:   tlsConfig,
						DisableKeepAlives: true,
					},
				}
				defer httpClient.CloseIdleConnections()

				response, err := httpClient.Get("https://" + arrangedServer.address + "/")
				if clientCase.wantSuccess {
					require.NoError(t, err)
					defer response.Body.Close()
					require.Equal(t, http.StatusNoContent, response.StatusCode)
					return
				}
				require.Error(t, err)
				if response != nil {
					response.Body.Close()
				}
			})
		}
	}

	require.EqualValues(t, 2, handlerRequests.Load())
	require.EqualValues(t, 2, primaryPeerVerifications.Load())
	require.EqualValues(t, 2, alternatePeerVerifications.Load())
}

func createTestCA(t *testing.T, commonName string) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          testSerialNumber(t),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return certificate, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func createTestCertificate(t *testing.T, authority *x509.Certificate, authorityKey *ecdsa.PrivateKey, commonName string, isServer bool) ([]byte, []byte, tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	extendedKeyUsage := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	if isServer {
		extendedKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	template := &x509.Certificate{
		SerialNumber:          testSerialNumber(t),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           extendedKeyUsage,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, authority, &key.PublicKey, authorityKey)
	require.NoError(t, err)
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	privateKeyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privateKeyDER})
	certificate, err := tls.X509KeyPair(certificatePEM, privateKeyPEM)
	require.NoError(t, err)
	return certificatePEM, privateKeyPEM, certificate
}

func testSerialNumber(t *testing.T) *big.Int {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)
	return serial
}

func writeTestFile(t *testing.T, dir, name string, contents []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, contents, 0o600))
	return path
}

func reserveTestAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address := listener.Addr().String()
	require.NoError(t, listener.Close())
	return address
}
