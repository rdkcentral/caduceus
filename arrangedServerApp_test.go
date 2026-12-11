// SPDX-FileCopyrightText: 2026 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/rdkcentral/arrange/arrangetls"
	"github.com/rdkcentral/touchstone"
	"github.com/rdkcentral/touchstone/touchhttp"
	"github.com/rdkcentral/webpa-common/v2/server"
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
			config, err := touchHTTPConfig(server.Metric{
				HandlerOptions: promhttp.HandlerOpts{ErrorHandling: test.mode},
			})
			require.NoError(t, err)
			require.Equal(t, test.expected, config.ErrorHandling)
		})
	}

	_, err := touchHTTPConfig(server.Metric{
		HandlerOptions: promhttp.HandlerOpts{ErrorHandling: promhttp.HandlerErrorHandling(99)},
	})
	require.Error(t, err)
}

func TestBasicServerConfigPreservesClientCA(t *testing.T) {
	config, _, err := basicServerConfig(server.Basic{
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

	webPA := &server.WebPA{
		ApplicationName: "caduceus",
		Primary: server.Basic{
			Name:    "caduceus.primary",
			Address: "127.0.0.1:0",
		},
		Metric: server.Metric{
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
	require.Equal(t, server.DefaultBuild, response.Header.Get("X-Caduceus-Build"))
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	require.Contains(t, string(body), "test_arranged_test_metric 1")
}
