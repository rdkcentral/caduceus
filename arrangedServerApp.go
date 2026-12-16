// SPDX-FileCopyrightText: 2026 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/rdkcentral/arrange/arrangehttp"
	"github.com/rdkcentral/arrange/arrangepprof"
	"github.com/rdkcentral/arrange/arrangetls"
	"github.com/rdkcentral/haelu"
	"github.com/rdkcentral/sallust"
	"github.com/rdkcentral/sallust/sallusthttp"
	"github.com/rdkcentral/touchstone"
	"github.com/rdkcentral/touchstone/touchhttp"
	"go.uber.org/fx"
	"go.uber.org/fx/fxevent"
	"go.uber.org/zap"
)

const (
	arrangedPrimaryServer   = "server_primary"
	arrangedAlternateServer = "server_alternate"
	arrangedHealthServer    = "server_health"
	arrangedMetricsServer   = "server_metrics"
	arrangedPprofServer     = "server_pprof"
)

type serverMetrics struct {
	activeConnections   *prometheus.GaugeVec
	rejectedConnections *prometheus.CounterVec
}

func newArrangeServerApp(logger *zap.Logger, webPA *webpaConfig, handler http.Handler, tf *touchstone.Factory, registerer prometheus.Registerer, gatherer prometheus.Gatherer) (*fx.App, error) {
	module, err := arrangedServerModule(logger, webPA, handler, tf, registerer, gatherer)
	if err != nil {
		return nil, err
	}

	app := fx.New(
		fx.WithLogger(func() fxevent.Logger {
			return &fxevent.ZapLogger{Logger: logger}
		}),
		fx.Decorate(func(shutdowner fx.Shutdowner) fx.Shutdowner {
			return &synchronizedShutdowner{Shutdowner: shutdowner}
		}),
		module,
	)
	if err := app.Err(); err != nil {
		return nil, fmt.Errorf("initialize arranged server application: %w", err)
	}

	return app, nil
}

func arrangedServerModule(logger *zap.Logger, webPA *webpaConfig, handler http.Handler, tf *touchstone.Factory, registerer prometheus.Registerer, gatherer prometheus.Gatherer) (fx.Option, error) {
	if logger == nil || webPA == nil || handler == nil || tf == nil {
		return nil, errors.New("logger, WebPA configuration, handler, and touchstone factory are required")
	}
	if webPA.Primary.Address == "" {
		return nil, errNoPrimaryAddress
	}

	headers := serverHeaders(webPA)
	metrics, err := newServerMetrics(tf)
	if err != nil {
		return nil, err
	}
	instrumentedHandler, err := instrumentServerHandler(tf, handler)
	if err != nil {
		return nil, err
	}

	primaryConfig, primaryOptions, err := basicServerConfig(webPA.Primary, headers, logger)
	if err != nil {
		return nil, fmt.Errorf("configure primary server: %w", err)
	}
	primaryListener := trackedListenerMiddleware(metrics.activeConnections.WithLabelValues("primary"), metrics.rejectedConnections.WithLabelValues("primary"), webPA.Primary.MaxConnections)

	appOptions := []fx.Option{
		provideArrangeServer(arrangedPrimaryServer, primaryConfig, instrumentedHandler, primaryOptions, primaryListener),
	}

	if webPA.Alternate.Address != "" {
		alternateConfig, alternateOptions, err := basicServerConfig(webPA.Alternate, headers, logger)
		if err != nil {
			return nil, fmt.Errorf("configure alternate server: %w", err)
		}
		alternateListener := trackedListenerMiddleware(metrics.activeConnections.WithLabelValues("alternate"), metrics.rejectedConnections.WithLabelValues("alternate"), webPA.Alternate.MaxConnections)
		appOptions = append(appOptions,
			provideArrangeServer(arrangedAlternateServer, alternateConfig, instrumentedHandler, alternateOptions, alternateListener),
		)
	}

	if webPA.Health.Address != "" {
		healthMonitor, err := haelu.NewMonitor()
		if err != nil {
			return nil, fmt.Errorf("configure health monitor: %w", err)
		}
		healthHandler, err := haelu.NewHandler(haelu.WithMonitor(healthMonitor))
		if err != nil {
			return nil, fmt.Errorf("configure health handler: %w", err)
		}
		healthMux := http.NewServeMux()
		healthMux.Handle("/health", healthHandler)
		healthConfig, healthOptions, err := supportingServerConfig(webPA.Health.Address, webPA.Health.Name, webPA.Health.CertificateFile, webPA.Health.KeyFile, webPA.Health.LogConnectionState, headers, logger, true)
		if err != nil {
			return nil, fmt.Errorf("configure health server: %w", err)
		}
		appOptions = append(appOptions,
			provideArrangeServer(arrangedHealthServer, healthConfig, healthMux, healthOptions),
		)
	}

	if webPA.Pprof.Address != "" {
		pprofConfig, pprofOptions, err := basicServerConfig(webPA.Pprof, headers, logger)
		if err != nil {
			return nil, fmt.Errorf("configure pprof server: %w", err)
		}
		appOptions = append(appOptions,
			provideArrangeServer(arrangedPprofServer, pprofConfig, arrangepprof.HTTP{}.New(), pprofOptions),
		)
	}

	if webPA.Metric.Address != "" {
		if registerer == nil || gatherer == nil {
			return nil, errors.New("metrics server requires a prometheus registerer and gatherer")
		}
		metricsConfig, err := metricServerConfig(webPA.Metric, headers, logger)
		if err != nil {
			return nil, fmt.Errorf("configure metrics server: %w", err)
		}
		handlerConfig, err := touchHTTPConfig(webPA.Metric)
		if err != nil {
			return nil, fmt.Errorf("configure metrics handler: %w", err)
		}
		appOptions = append(appOptions,
			fx.Supply(
				fx.Annotate(registerer, fx.As(new(prometheus.Registerer))),
				fx.Annotate(gatherer, fx.As(new(prometheus.Gatherer))),
				handlerConfig,
			),
			touchhttp.Provide(),
			fx.Provide(fx.Annotate(
				func(h touchhttp.Handler) http.Handler {
					mux := http.NewServeMux()
					mux.Handle("/metrics", h)
					return mux
				},
				fx.ResultTags(`name:"server_metrics.handler"`),
			)),
			provideArrangeServer(arrangedMetricsServer, metricsConfig, nil, metricServerOptions(webPA.Metric, logger)),
		)
	}

	return fx.Module("arranged-server", appOptions...), nil
}

func provideArrangeServer(name string, config arrangehttp.ServerConfig, handler http.Handler, options []arrangehttp.Option[http.Server], listenerMiddleware ...func(net.Listener) net.Listener) fx.Option {
	external := make([]any, 0, len(options)+len(listenerMiddleware))
	for _, option := range options {
		external = append(external, option)
	}
	for _, middleware := range listenerMiddleware {
		external = append(external, middleware)
	}

	providers := []fx.Option{
		fx.Provide(fx.Annotate(
			func() arrangehttp.ServerConfig { return config },
			fx.ResultTags(fmt.Sprintf(`name:"%s.config"`, name)),
		)),
	}
	if handler != nil {
		providers = append(providers, fx.Provide(fx.Annotate(
			func() http.Handler { return handler },
			fx.ResultTags(fmt.Sprintf(`name:"%s.handler"`, name)),
		)))
	}
	providers = append(providers, arrangehttp.ProvideServer(name, external...))
	return fx.Options(providers...)
}

func serverHeaders(webPA *webpaConfig) http.Header {
	build, fqdn, region, flavor := webPA.Build, webPA.Server, webPA.Region, webPA.Flavor
	if build == "" {
		build = defaultBuild
	}
	if fqdn == "" {
		fqdn = defaultServer
	}
	if region == "" {
		region = defaultRegion
	}
	if flavor == "" {
		flavor = defaultFlavor
	}
	return http.Header{
		fmt.Sprintf("X-%s-Build", webPA.ApplicationName):      {build},
		fmt.Sprintf("X-%s-Server", webPA.ApplicationName):     {fqdn},
		fmt.Sprintf("X-%s-Region", webPA.ApplicationName):     {region},
		fmt.Sprintf("X-%s-Flavor", webPA.ApplicationName):     {flavor},
		fmt.Sprintf("X-%s-Start-Time", webPA.ApplicationName): {time.Now().UTC().Format(time.RFC822)},
	}
}

func basicServerConfig(basic basicServerSettings, headers http.Header, logger *zap.Logger) (arrangehttp.ServerConfig, []arrangehttp.Option[http.Server], error) {
	var clientCAs []string
	if basic.ClientCACertFile != "" {
		clientCAs = []string{basic.ClientCACertFile}
	}
	tlsConfig, err := arrangeTLSConfig(basic.CertificateFile, basic.KeyFile, clientCAs, basic.MinVersion, basic.MaxVersion)
	if err != nil {
		return arrangehttp.ServerConfig{}, nil, err
	}

	config := arrangehttp.ServerConfig{
		Address:           basic.Address,
		ReadTimeout:       durationOrDefault(basic.ReadTimeout, defaultReadTimeout),
		ReadHeaderTimeout: basic.ReadHeaderTimeout,
		WriteTimeout:      durationOrDefault(basic.WriteTimeout, defaultWriteTimeout),
		IdleTimeout:       durationOrDefault(basic.IdleTimeout, defaultIdleTimeout),
		MaxHeaderBytes:    intOrDefault(basic.MaxHeaderBytes, defaultMaxHeaderBytes),
		Header:            headers,
		TLS:               tlsConfig,
	}
	options := commonServerOptions(basic.Name, basic.LogConnectionState, logger)
	options = append(options, arrangehttp.AsOption[http.Server](func(s *http.Server) {
		s.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
		if basic.DisableKeepAlives {
			s.SetKeepAlivesEnabled(false)
		}
		if basic.PeerVerifyFunc != nil && s.TLSConfig != nil {
			s.TLSConfig.VerifyConnection = func(state tls.ConnectionState) error {
				if len(state.PeerCertificates) == 0 {
					return nil
				}
				rawCertificates := make([][]byte, len(state.PeerCertificates))
				for i, certificate := range state.PeerCertificates {
					rawCertificates[i] = certificate.Raw
				}
				return basic.PeerVerifyFunc(rawCertificates, state.VerifiedChains)
			}
		}
	}))
	return config, options, nil
}

func supportingServerConfig(address, name string, certificates, keys []string, logConnectionState bool, headers http.Header, logger *zap.Logger, keepAlives bool) (arrangehttp.ServerConfig, []arrangehttp.Option[http.Server], error) {
	tlsConfig, err := arrangeTLSConfig(certificates, keys, nil, 0, 0)
	if err != nil {
		return arrangehttp.ServerConfig{}, nil, err
	}
	config := arrangehttp.ServerConfig{
		Address:        address,
		WriteTimeout:   defaultWriteTimeout,
		IdleTimeout:    defaultIdleTimeout,
		MaxHeaderBytes: defaultMaxHeaderBytes,
		Header:         headers,
		TLS:            tlsConfig,
	}
	options := commonServerOptions(name, logConnectionState, logger)
	options = append(options, arrangehttp.AsOption[http.Server](func(s *http.Server) {
		if !keepAlives {
			s.SetKeepAlivesEnabled(false)
		}
	}))
	return config, options, nil
}

func metricServerConfig(metric metricServerSettings, headers http.Header, logger *zap.Logger) (arrangehttp.ServerConfig, error) {
	tlsConfig, err := arrangeTLSConfig(metric.CertificateFile, metric.KeyFile, nil, 0, 0)
	if err != nil {
		return arrangehttp.ServerConfig{}, err
	}
	return arrangehttp.ServerConfig{
		Address:        metric.Address,
		WriteTimeout:   defaultWriteTimeout,
		IdleTimeout:    defaultIdleTimeout,
		MaxHeaderBytes: defaultMaxHeaderBytes,
		Header:         headers,
		TLS:            tlsConfig,
	}, nil
}

func touchHTTPConfig(metric metricServerSettings) (touchhttp.Config, error) {
	var errorHandling string
	switch metric.HandlerOptions.ErrorHandling {
	case promhttp.HTTPErrorOnError:
		errorHandling = touchhttp.HTTPErrorOnError
	case promhttp.ContinueOnError:
		errorHandling = touchhttp.ContinueOnError
	case promhttp.PanicOnError:
		errorHandling = touchhttp.PanicOnError
	default:
		return touchhttp.Config{}, fmt.Errorf("unsupported metrics error handling mode %d", metric.HandlerOptions.ErrorHandling)
	}
	return touchhttp.Config{
		ErrorHandling:       errorHandling,
		DisableCompression:  metric.HandlerOptions.DisableCompression,
		MaxRequestsInFlight: metric.HandlerOptions.MaxRequestsInFlight,
		Timeout:             metric.HandlerOptions.Timeout,
		EnableOpenMetrics:   metric.HandlerOptions.EnableOpenMetrics,
	}, nil
}

func metricServerOptions(metric metricServerSettings, logger *zap.Logger) []arrangehttp.Option[http.Server] {
	options := commonServerOptions(metric.Name, metric.LogConnectionState, logger)
	return append(options, arrangehttp.AsOption[http.Server](func(s *http.Server) {
		s.SetKeepAlivesEnabled(false)
	}))
}

func commonServerOptions(name string, logConnectionState bool, logger *zap.Logger) []arrangehttp.Option[http.Server] {
	options := []arrangehttp.Option[http.Server]{
		arrangehttp.ErrorLog(sallust.NewServerLogger(name, logger)),
	}
	if logConnectionState {
		options = append(options, arrangehttp.ConnState(
			sallusthttp.NewConnStateLogger(logger, zap.DebugLevel, zap.String("serverName", name)),
		))
	}
	return options
}

func arrangeTLSConfig(certificates, keys, clientCAs []string, minVersion, maxVersion uint16) (*arrangetls.Config, error) {
	if len(certificates) == 0 && len(keys) == 0 {
		return nil, nil
	}
	if len(certificates) == 0 || len(certificates) != len(keys) {
		return nil, errors.New("certificate and key file counts differ")
	}

	config := &arrangetls.Config{
		MinVersion: minVersion,
		MaxVersion: maxVersion,
		ClientCAs:  append(arrangetls.ExternalCertPool(nil), clientCAs...),
	}
	if config.MinVersion == 0 {
		config.MinVersion = tls.VersionTLS12
	}
	for i := range certificates {
		config.Certificates = append(config.Certificates, arrangetls.ExternalCertificate{
			CertificateFile: certificates[i],
			KeyFile:         keys[i],
		})
	}
	return config, nil
}

func durationOrDefault(value, fallback time.Duration) time.Duration {
	if value > 0 {
		return value
	}
	return fallback
}

func intOrDefault(value, fallback int) int {
	if value > 0 {
		return value
	}
	return fallback
}

func newServerMetrics(tf *touchstone.Factory) (serverMetrics, error) {
	active, err := tf.NewGaugeVec(prometheus.GaugeOpts{
		Name: activeConnections,
		Help: "The number of active connections associated with a listener",
	}, "server")
	if err != nil {
		return serverMetrics{}, fmt.Errorf("create active connections gauge: %w", err)
	}
	rejected, err := tf.NewCounterVec(prometheus.CounterOpts{
		Name: rejectedConnections,
		Help: "The total number of connections rejected due to exceeding the limit",
	}, "server")
	if err != nil {
		return serverMetrics{}, fmt.Errorf("create rejected connections counter: %w", err)
	}
	maxProcs, err := tf.NewGauge(prometheus.GaugeOpts{
		Name: maximumProcessors,
		Help: "The number of current maximum processors this processes is allowed to use.",
	})
	if err != nil {
		return serverMetrics{}, fmt.Errorf("create maximum processors gauge: %w", err)
	}
	maxProcs.Set(float64(runtime.GOMAXPROCS(0)))

	return serverMetrics{activeConnections: active, rejectedConnections: rejected}, nil
}

func instrumentServerHandler(tf *touchstone.Factory, handler http.Handler) (http.Handler, error) {
	requests, err := tf.NewCounterVec(prometheus.CounterOpts{
		Name: apiRequestsTotal,
		Help: "A counter for requests to the handler",
	}, "code", "method")
	if err != nil {
		return nil, fmt.Errorf("create API requests counter: %w", err)
	}
	inFlight, err := tf.NewGaugeVec(prometheus.GaugeOpts{
		Name: inFlightRequests,
		Help: "A gauge of requests currently being served by the handler.",
	})
	if err != nil {
		return nil, fmt.Errorf("create in-flight requests gauge: %w", err)
	}
	duration, err := tf.NewHistogramVec(prometheus.HistogramOpts{
		Name:    requestDurationSeconds,
		Help:    "A histogram of latencies for requests.",
		Buckets: []float64{0.0625, 0.125, .25, .5, 1, 5, 10, 20, 40, 80, 160},
	})
	if err != nil {
		return nil, fmt.Errorf("create request duration histogram: %w", err)
	}
	requestSize, err := tf.NewHistogramVec(prometheus.HistogramOpts{
		Name:    requestSizeBytes,
		Help:    "A histogram of request sizes for requests.",
		Buckets: []float64{200, 500, 900, 1500},
	})
	if err != nil {
		return nil, fmt.Errorf("create request size histogram: %w", err)
	}
	responseSize, err := tf.NewHistogramVec(prometheus.HistogramOpts{
		Name:    responseSizeBytes,
		Help:    "A histogram of response sizes for requests.",
		Buckets: []float64{200, 500, 900, 1500},
	})
	if err != nil {
		return nil, fmt.Errorf("create response size histogram: %w", err)
	}
	headerDuration, err := tf.NewHistogramVec(prometheus.HistogramOpts{
		Name:    timeWritingHeaderSeconds,
		Help:    "A histogram of latencies for writing HTTP headers.",
		Buckets: []float64{0, 1, 2, 3},
	})
	if err != nil {
		return nil, fmt.Errorf("create response header duration histogram: %w", err)
	}

	return promhttp.InstrumentHandlerInFlight(inFlight.WithLabelValues(),
		promhttp.InstrumentHandlerCounter(requests,
			promhttp.InstrumentHandlerDuration(duration,
				promhttp.InstrumentHandlerResponseSize(responseSize,
					promhttp.InstrumentHandlerRequestSize(requestSize,
						promhttp.InstrumentHandlerTimeToWriteHeader(headerDuration, handler),
					),
				),
			),
		),
	), nil
}

func trackedListenerMiddleware(active prometheus.Gauge, rejected prometheus.Counter, maxConnections int) func(net.Listener) net.Listener {
	return func(listener net.Listener) net.Listener {
		var slots chan struct{}
		if maxConnections > 0 {
			slots = make(chan struct{}, maxConnections)
		}
		return &trackedListener{
			Listener: listener,
			slots:    slots,
			active:   active,
			rejected: rejected,
		}
	}
}

type trackedListener struct {
	net.Listener
	slots    chan struct{}
	active   prometheus.Gauge
	rejected prometheus.Counter
}

func (listener *trackedListener) Accept() (net.Conn, error) {
	for {
		conn, err := listener.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if listener.slots != nil {
			select {
			case listener.slots <- struct{}{}:
			default:
				listener.rejected.Inc()
				_ = conn.Close()
				continue
			}
		}
		listener.active.Inc()
		return &trackedConn{
			Conn:  conn,
			slots: listener.slots,
			gauge: listener.active,
		}, nil
	}
}

type trackedConn struct {
	net.Conn
	slots chan struct{}
	gauge prometheus.Gauge
	once  sync.Once
}

// Serialize Arrange's concurrent calls because Fx's shutdowner mutates shared exit-code state.
type synchronizedShutdowner struct {
	fx.Shutdowner
	mutex sync.Mutex
}

func (shutdowner *synchronizedShutdowner) Shutdown(options ...fx.ShutdownOption) error {
	shutdowner.mutex.Lock()
	defer shutdowner.mutex.Unlock()
	return shutdowner.Shutdowner.Shutdown(options...)
}

func (conn *trackedConn) Close() error {
	err := conn.Conn.Close()
	conn.once.Do(func() {
		conn.gauge.Dec()
		if conn.slots != nil {
			<-conn.slots
		}
	})
	return err
}
