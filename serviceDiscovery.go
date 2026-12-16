// SPDX-FileCopyrightText: 2026 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-kit/kit/sd/zk"
	"github.com/hashicorp/consul/api"
	"github.com/rdkcentral/praetor"
	"github.com/rdkcentral/praetor/praetorsd"
	"github.com/spf13/viper"
	"go.uber.org/fx"
	"go.uber.org/fx/fxevent"
	"go.uber.org/zap"
)

const (
	defaultServiceScheme    = "https"
	defaultZookeeperServer  = "localhost:2181"
	defaultZookeeperName    = "test"
	defaultZookeeperPath    = "/xmidt/test"
	defaultZookeeperAddress = "localhost"
	defaultZookeeperPort    = 8080
	defaultZookeeperScheme  = "http"
	defaultZookeeperConnect = 5 * time.Second
	defaultZookeeperSession = 10 * time.Second
)

var errNoServiceDiscovery = errors.New("no service discovery configured")

type serviceDiscoveryConfig struct {
	DefaultScheme string
	Fixed         []string
	Zookeeper     *zookeeperServiceConfig
	Consul        *consulServiceConfig
}

type consulServiceConfig struct {
	Client            *api.Config
	DisableGenerateID bool
	Registrations     []api.AgentServiceRegistration
	Watches           []consulWatchConfig
}

type consulWatchConfig struct {
	Service         string
	Tags            []string
	PassingOnly     bool
	CrossDatacenter bool
	QueryOptions    api.QueryOptions
}

type zookeeperServiceConfig struct {
	Client        zookeeperClientConfig
	Registrations []zookeeperRegistration
	Watches       []string
}

type zookeeperClientConfig struct {
	Connection     string
	Servers        []string
	ConnectTimeout time.Duration
	SessionTimeout time.Duration
}

type zookeeperRegistration struct {
	Name    string
	Path    string
	Address string
	Port    int
	Scheme  string
}

func startServiceDiscovery(logger *zap.Logger, config *viper.Viper) (func() error, error) {
	var options serviceDiscoveryConfig
	if err := config.Unmarshal(&options); err != nil {
		return nil, err
	}

	if len(options.Fixed) > 0 {
		logger.Info("using a fixed set of instances for service discovery", zap.Strings("instances", options.Fixed))
		return func() error { return nil }, nil
	}
	if options.Zookeeper != nil {
		logger.Info("using zookeeper for service discovery")
		return startZookeeperServiceDiscovery(logger, *options.Zookeeper)
	}
	if options.Consul != nil {
		logger.Info("using consul for service discovery")
		return startConsulServiceDiscovery(logger, options.DefaultScheme, *options.Consul)
	}
	return nil, errNoServiceDiscovery
}

func startConsulServiceDiscovery(logger *zap.Logger, defaultScheme string, options consulServiceConfig) (func() error, error) {
	if len(options.Watches) == 0 && len(options.Registrations) == 0 {
		return nil, errors.New("no watches or registrations configured")
	}

	seenInstances := make(map[string]bool, len(options.Registrations))
	builder := new(praetorsd.DefinitionsBuilder)
	for _, registration := range options.Registrations {
		instance := serviceInstance(defaultScheme, registration.Address, registration.Port)
		if seenInstances[instance] {
			logger.Warn("skipping duplicate registration", zap.String("instance", instance))
			continue
		}
		seenInstances[instance] = true

		if !options.DisableGenerateID {
			if err := ensureConsulRegistrationIDs(&registration); err != nil {
				return nil, fmt.Errorf("generate Consul registration ID: %w", err)
			}
		}
		builder.DefineService(registration)
	}
	definitions, err := builder.Build()
	if err != nil {
		return nil, fmt.Errorf("build Consul registrations: %w", err)
	}

	consulConfig := api.DefaultConfig()
	if options.Client != nil {
		consulConfig = options.Client
	}
	app := fx.New(
		fx.WithLogger(func() fxevent.Logger {
			return &fxevent.ZapLogger{Logger: logger}
		}),
		fx.Supply(*consulConfig, definitions),
		praetor.Provide(),
		fx.Provide(newConsulRegistrars),
		fx.Invoke(func(praetorsd.Registrars) {}),
	)
	if err := app.Err(); err != nil {
		return nil, fmt.Errorf("initialize Consul service discovery: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), defaultKeyClientTimeout)
	err = app.Start(ctx)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("start Consul service discovery: %w", err)
	}
	return func() error {
		ctx, cancel := context.WithTimeout(context.Background(), defaultKeyClientTimeout)
		defer cancel()
		return app.Stop(ctx)
	}, nil
}

type consulRegistrarsIn struct {
	fx.In

	Definitions *praetorsd.Definitions
	Agent       *api.Agent
	Lifecycle   fx.Lifecycle
}

func newConsulRegistrars(in consulRegistrarsIn) (praetorsd.Registrars, error) {
	registrars, err := praetorsd.NewRegistrars(
		in.Definitions,
		praetorsd.WithAgentRegisterer(in.Agent),
		praetorsd.WithAgentDeregisterer(in.Agent),
		praetorsd.WithTTLUpdater(in.Agent),
	)
	if err != nil {
		return nil, err
	}

	for _, registrar := range registrars.Registrars() {
		in.Lifecycle.Append(fx.StartStopHook(registrar.Register, registrar.Deregister))
	}
	return registrars, nil
}

func startZookeeperServiceDiscovery(logger *zap.Logger, options zookeeperServiceConfig) (func() error, error) {
	if len(options.Watches) == 0 && len(options.Registrations) == 0 {
		return nil, errors.New("no watches or registrations configured")
	}
	servers := zookeeperServers(options.Client)
	client, err := zk.NewClient(
		servers,
		zapKitLogger{logger: logger},
		zk.ConnectTimeout(positiveOrDefault(options.Client.ConnectTimeout, defaultZookeeperConnect)),
		zk.SessionTimeout(positiveOrDefault(options.Client.SessionTimeout, defaultZookeeperSession)),
	)
	if err != nil {
		return nil, fmt.Errorf("connect to ZooKeeper: %w", err)
	}

	registrars := make([]*zk.Registrar, 0, len(options.Registrations))
	seenInstances := make(map[string]bool, len(options.Registrations))
	for _, registration := range options.Registrations {
		instance := registration.instance()
		if seenInstances[instance] {
			logger.Warn("skipping duplicate registration", zap.String("instance", instance))
			continue
		}
		seenInstances[instance] = true
		registrars = append(registrars, zk.NewRegistrar(client, registration.service(), zapKitLogger{logger: logger}))
	}
	for _, registrar := range registrars {
		registrar.Register()
	}

	return func() error {
		for i := len(registrars) - 1; i >= 0; i-- {
			registrars[i].Deregister()
		}
		client.Stop()
		return nil
	}, nil
}

func ensureConsulRegistrationIDs(registration *api.AgentServiceRegistration) error {
	if registration.ID == "" {
		id, err := newServiceID()
		if err != nil {
			return err
		}
		registration.ID = id
	}
	if registration.Check != nil && registration.Check.CheckID == "" {
		id, err := newServiceID()
		if err != nil {
			return err
		}
		registration.Check.CheckID = id
	}
	for _, check := range registration.Checks {
		if check == nil || check.CheckID != "" {
			continue
		}
		id, err := newServiceID()
		if err != nil {
			return err
		}
		check.CheckID = id
	}
	return nil
}

func newServiceID() (string, error) {
	data := make([]byte, 16)
	if _, err := rand.Read(data); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
}

func (registration zookeeperRegistration) service() zk.Service {
	return zk.Service{
		Path: registration.path(),
		Name: registration.name(),
		Data: []byte(registration.instance()),
	}
}

func (registration zookeeperRegistration) instance() string {
	scheme := registration.Scheme
	if scheme == "" {
		scheme = defaultZookeeperScheme
	}
	address := registration.Address
	if address == "" {
		address = defaultZookeeperAddress
	}
	port := registration.Port
	if port <= 0 {
		port = defaultZookeeperPort
	}
	return serviceInstance(scheme, address, port)
}

func (registration zookeeperRegistration) name() string {
	if registration.Name == "" {
		return defaultZookeeperName
	}
	return registration.Name
}

func (registration zookeeperRegistration) path() string {
	if registration.Path == "" {
		return defaultZookeeperPath
	}
	return registration.Path
}

func zookeeperServers(config zookeeperClientConfig) []string {
	servers := make([]string, 0, len(config.Servers)+1)
	if config.Connection != "" {
		for server := range strings.SplitSeq(config.Connection, ",") {
			servers = append(servers, strings.TrimSpace(server))
		}
	}
	servers = append(servers, config.Servers...)
	if len(servers) == 0 {
		servers = append(servers, defaultZookeeperServer)
	}
	return servers
}

func serviceInstance(scheme, address string, port int) string {
	if scheme == "" {
		scheme = defaultServiceScheme
	}
	defaultPort := (strings.EqualFold(scheme, "http") && port == 80) ||
		(strings.EqualFold(scheme, "https") && port == 443)
	if port > 0 && !defaultPort {
		return fmt.Sprintf("%s://%s:%d", scheme, address, port)
	}
	return fmt.Sprintf("%s://%s", scheme, address)
}

func positiveOrDefault(value, fallback time.Duration) time.Duration {
	if value > 0 {
		return value
	}
	return fallback
}

type zapKitLogger struct {
	logger *zap.Logger
}

func (logger zapKitLogger) Log(keyvals ...any) error {
	fields := make([]zap.Field, 0, len(keyvals)/2)
	for i := 0; i+1 < len(keyvals); i += 2 {
		fields = append(fields, zap.Any(fmt.Sprint(keyvals[i]), keyvals[i+1]))
	}
	logger.logger.Info("service discovery", fields...)
	return nil
}
