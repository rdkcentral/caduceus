// SPDX-FileCopyrightText: 2025 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/rdkcentral/sallust"
	"github.com/rdkcentral/touchstone"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The webhook metric names predate the ancla upgrade and dashboards depend on them.
func TestMetricsWebhookMeasures(t *testing.T) {
	cfg := touchstone.Config{DefaultNamespace: "n", DefaultSubsystem: "s"}
	gatherer, registerer, err := touchstone.New(cfg)
	require.NoError(t, err)

	_, _, _, measures, err := Metrics(touchstone.NewFactory(cfg, sallust.Default(), registerer))
	require.NoError(t, err)
	require.NotNil(t, measures.ListSize)
	require.NotNil(t, measures.PollsTotal)

	measures.ListSize.Set(3)
	measures.PollsTotal.With(prometheus.Labels{outcomeLabel: "success"}).Add(1)

	families, err := gatherer.Gather()
	require.NoError(t, err)

	names := map[string]bool{}
	for _, family := range families {
		names[family.GetName()] = true
	}
	assert.True(t, names["n_s_webhook_list_size"], "webhook_list_size missing: %v", keys(names))
	assert.True(t, names["n_s_chrysom_polls_total"], "chrysom_polls_total missing: %v", keys(names))
}

func TestMetricsPreserveTouchstoneNamespaceWithoutSubsystem(t *testing.T) {
	applicationConfig := touchstone.Config{DefaultNamespace: "xmidt"}
	serverAuthConfig := migratedServerAuthTouchstoneConfig(applicationConfig, "", "")
	require.Equal(t, "xmidt", serverAuthConfig.DefaultNamespace)
	require.Equal(t, applicationName, serverAuthConfig.DefaultSubsystem)

	gatherer, registerer, err := touchstone.New(serverAuthConfig)
	require.NoError(t, err)
	applicationFactory := touchstone.NewFactory(applicationConfig, sallust.Default(), registerer)
	serverAuthFactory := touchstone.NewFactory(serverAuthConfig, sallust.Default(), registerer)

	_, _, outboundMetrics, _, err := Metrics(applicationFactory)
	require.NoError(t, err)
	outboundMetrics.deliveryCounter.WithLabelValues("url", "reason", "event", "200").Inc()
	authMetrics, err := newAuthMetrics(serverAuthFactory)
	require.NoError(t, err)
	authMetrics.validation.WithLabelValues(outcomeAccepted).Inc()

	families, err := gatherer.Gather()
	require.NoError(t, err)
	names := map[string]bool{}
	for _, family := range families {
		names[family.GetName()] = true
	}
	assert.True(t, names["xmidt_delivery_count"])
	assert.False(t, names["xmidt_caduceus_delivery_count"])
	assert.True(t, names["xmidt_caduceus_auth_validation"])
}

func TestMetricsPreferExplicitServerAuthPrefixes(t *testing.T) {
	applicationConfig := touchstone.Config{DefaultNamespace: "application", DefaultSubsystem: "metrics"}
	serverAuthConfig := migratedServerAuthTouchstoneConfig(applicationConfig, "legacy", "server")
	require.Equal(t, "legacy", serverAuthConfig.DefaultNamespace)
	require.Equal(t, "server", serverAuthConfig.DefaultSubsystem)

	gatherer, registerer, err := touchstone.New(serverAuthConfig)
	require.NoError(t, err)
	applicationFactory := touchstone.NewFactory(applicationConfig, sallust.Default(), registerer)
	serverAuthFactory := touchstone.NewFactory(serverAuthConfig, sallust.Default(), registerer)

	_, _, outboundMetrics, _, err := Metrics(applicationFactory)
	require.NoError(t, err)
	outboundMetrics.deliveryCounter.WithLabelValues("url", "reason", "event", "200").Inc()
	authMetrics, err := newAuthMetrics(serverAuthFactory)
	require.NoError(t, err)
	authMetrics.validation.WithLabelValues(outcomeAccepted).Inc()

	families, err := gatherer.Gather()
	require.NoError(t, err)
	names := map[string]bool{}
	for _, family := range families {
		names[family.GetName()] = true
	}
	assert.True(t, names["application_metrics_delivery_count"])
	assert.True(t, names["legacy_server_auth_validation"])
	assert.False(t, names["application_metrics_auth_validation"])
}

func keys(m map[string]bool) string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return strings.Join(out, ",")
}
