// SPDX-FileCopyrightText: 2026 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"github.com/hashicorp/consul/api"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestStartServiceDiscoveryWithFixedInstances(t *testing.T) {
	config := viper.New()
	config.Set("fixed", []string{"http://one.example:8080", "http://two.example:8080"})

	closeServiceDiscovery, err := startServiceDiscovery(zap.NewNop(), config)
	require.NoError(t, err)
	require.NoError(t, closeServiceDiscovery())
}

func TestStartServiceDiscoveryRequiresConfiguration(t *testing.T) {
	_, err := startServiceDiscovery(zap.NewNop(), viper.New())
	require.ErrorIs(t, err, errNoServiceDiscovery)
}

func TestConsulServiceDiscoveryRegistersAndDeregisters(t *testing.T) {
	var (
		mu       sync.Mutex
		requests []string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	serverURL, err := url.Parse(server.URL)
	require.NoError(t, err)
	consulConfig := api.DefaultConfig()
	consulConfig.Address = serverURL.Host
	consulConfig.Scheme = serverURL.Scheme

	closeServiceDiscovery, err := startConsulServiceDiscovery(zap.NewNop(), "http", consulServiceConfig{
		Client: consulConfig,
		Registrations: []api.AgentServiceRegistration{
			{
				ID:      "caduceus-test",
				Name:    "caduceus",
				Address: "127.0.0.1",
				Port:    8080,
			},
			{
				ID:      "caduceus-metrics",
				Name:    "caduceus-metrics",
				Address: "127.0.0.1",
				Port:    8080,
			},
		},
	})
	require.NoError(t, err)
	require.NoError(t, closeServiceDiscovery())

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{
		"PUT /v1/agent/service/register",
		"PUT /v1/agent/service/register",
		"PUT /v1/agent/service/deregister/caduceus-metrics",
		"PUT /v1/agent/service/deregister/caduceus-test",
	}, requests)
}

func TestZookeeperRegistrationDefaults(t *testing.T) {
	registration := zookeeperRegistration{}
	require.Equal(t, "test", registration.name())
	require.Equal(t, "/xmidt/test", registration.path())
	require.Equal(t, "http://localhost:8080", string(registration.service().Data))
	require.Equal(t, []string{"localhost:2181"}, zookeeperServers(zookeeperClientConfig{}))
}
