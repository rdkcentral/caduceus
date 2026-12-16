// SPDX-FileCopyrightText: 2026 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/x509"
	"errors"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.uber.org/zap"
)

const (
	defaultBuild  = "development"
	defaultServer = "localhost"
	defaultRegion = "local"
	defaultFlavor = "development"

	defaultPrimaryAddress = ":8080"
	defaultHealthAddress  = ":8081"
	defaultMetricsAddress = ":8082"
	defaultPprofAddress   = ":6060"
	defaultProject        = "xmidt"

	alternateSuffix = "alternate"
	healthSuffix    = "health"
	metricsSuffix   = "metrics"
	pprofSuffix     = "pprof"

	apiRequestsTotal         = "api_requests_total"
	inFlightRequests         = "in_flight_requests"
	activeConnections        = "active_connections"
	rejectedConnections      = "rejected_connections"
	requestDurationSeconds   = "request_duration_seconds"
	requestSizeBytes         = "request_size_bytes"
	responseSizeBytes        = "response_size_bytes"
	timeWritingHeaderSeconds = "time_writing_header_seconds"
	maximumProcessors        = "maximum_processors"
)

const (
	defaultHealthLogInterval  = 60 * time.Second
	defaultIdleTimeout        = 15 * time.Second
	defaultReadHeaderTimeout  = 0 * time.Second
	defaultReadTimeout        = 5 * time.Second
	defaultWriteTimeout       = 30 * time.Minute
	defaultMaxHeaderBytes     = http.DefaultMaxHeaderBytes
	defaultLogConnectionState = false
)

var errNoPrimaryAddress = errors.New("no primary address configured")

type webpaConfig struct {
	ApplicationName string
	Primary         basicServerSettings
	Alternate       basicServerSettings
	Health          healthServerSettings
	Pprof           basicServerSettings
	Metric          metricServerSettings
	Build           string
	Server          string
	Region          string
	Flavor          string
	Log             *[]zap.Field
}

type basicServerSettings struct {
	Name               string
	Address            string
	CertificateFile    []string
	KeyFile            []string
	ClientCACertFile   string
	LogConnectionState bool
	MinVersion         uint16
	MaxVersion         uint16
	PeerVerifyFunc     func([][]byte, [][]*x509.Certificate) error
	MaxConnections     int
	DisableKeepAlives  bool
	MaxHeaderBytes     int
	IdleTimeout        time.Duration
	ReadHeaderTimeout  time.Duration
	ReadTimeout        time.Duration
	WriteTimeout       time.Duration
}

type healthServerSettings struct {
	Name               string
	Address            string
	CertificateFile    []string
	KeyFile            []string
	LogConnectionState bool
	LogInterval        time.Duration
	Options            []string
}

type metricServerSettings struct {
	Name               string
	Address            string
	CertificateFile    []string
	KeyFile            []string
	LogConnectionState bool
	HandlerOptions     promhttp.HandlerOpts
	MetricsOptions     metricOptions
}

type metricOptions struct {
	Namespace string
	Subsystem string
}
