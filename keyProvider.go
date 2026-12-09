// SPDX-FileCopyrightText: 2026 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/rdkcentral/clortho"
	"github.com/rdkcentral/clortho/clorthometrics"
	"github.com/rdkcentral/clortho/clorthozap"
	"github.com/rdkcentral/touchstone"
	"go.uber.org/zap"
)

const (
	// defaultKeyClientTimeout bounds an exchange with a key server when the
	// configuration gives no timeout.  clortho supplies no client of its own,
	// and a client with no timeout lets a server that stops answering hold
	// every token lookup that waits on it.
	defaultKeyClientTimeout = 30 * time.Second

	// defaultKeyDialerTimeout bounds connection establishment to a key server
	// when the configuration gives no timeout.
	defaultKeyDialerTimeout = 5 * time.Second

	// defaultKeyStartupTimeout bounds how long the service waits for its key
	// sets to load before it begins accepting requests.
	defaultKeyStartupTimeout = 30 * time.Second
)

// KeyConfig is the jwtValidator.config section: the providers of JWT
// verification keys and the HTTP client they reach key servers with.
//
// The provider lists are clortho's own configuration types.  They carry no
// struct tags, so a key in the file is the field name, matched without regard
// to case: keySets, sources, uri, refreshInterval, and so on.  The one field a
// file cannot hold, the *http.Client of each source, is filled in from Client.
type KeyConfig struct {
	// Client configures the HTTP client given to every http or https key
	// source and to every per-key provider.
	Client KeyClientConfig

	// KeySets, PerKeys and Fixed are the providers to build.  Keys that are
	// refreshed on a schedule (KeySets) and fixed keys are asked for before
	// keys fetched on demand (PerKeys).
	KeySets []clortho.KeySetConfig
	PerKeys []clortho.PerKeyConfig
	Fixed   []clortho.FixedKeyConfig
}

// KeyClientConfig configures the HTTP client used to fetch keys.
type KeyClientConfig struct {
	// ClientTimeout bounds a whole exchange with a key server, including
	// reading the body.  Defaults to 30s.
	ClientTimeout time.Duration

	// NetDialerTimeout bounds connection establishment.  Defaults to 5s.
	NetDialerTimeout time.Duration

	// StartupTimeout bounds the wait for every key-set source to load once.
	// Defaults to 30s.
	StartupTimeout time.Duration
}

// keySource is what newKeyProvider makes from a KeyConfig.
type keySource struct {
	// Provider supplies verification keys.  It is nil when the configuration
	// names no source of keys.
	Provider jws.KeyProvider

	// KeySets poll their sources, and must be started and stopped.
	KeySets []*clortho.KeySetProvider
}

// keyListener listens to both the refreshes of key sets and the fetches of
// single keys.
type keyListener interface {
	clortho.Listener
	clortho.FetchListener
}

// newKeyProvider builds the providers cfg asks for.  A token without a key ID
// is verified with the key defaultKeyID.
func newKeyProvider(cfg KeyConfig, logger *zap.Logger, factory *touchstone.Factory) (keySource, error) {
	var (
		source    keySource
		providers combinedKeyProvider
		perKeys   []*clortho.PerKeyProvider
		errs      []error
		client    = newKeyHTTPClient(cfg.Client)
	)

	for i, c := range cfg.Fixed {
		p, err := clortho.NewFixedKeyProvider(c)
		if err != nil {
			errs = append(errs, fmt.Errorf("fixed key provider %d: %w", i, err))
			continue
		}

		providers = append(providers, p)
	}

	for i, c := range cfg.KeySets {
		// a file source takes no client, and clortho rejects one that is given one
		for j := range c.Sources {
			if isHTTPURI(c.Sources[j].URI) {
				c.Sources[j].Client = client
			}
		}

		p, err := clortho.NewKeySetProvider(c)
		if err != nil {
			errs = append(errs, fmt.Errorf("key set provider %d: %w", i, err))
			continue
		}

		source.KeySets = append(source.KeySets, p)
		providers = append(providers, p)
	}

	for i, c := range cfg.PerKeys {
		c.Client = client
		p, err := clortho.NewPerKeyProvider(c)
		if err != nil {
			errs = append(errs, fmt.Errorf("per-key provider %d: %w", i, err))
			continue
		}

		perKeys = append(perKeys, p)
		providers = append(providers, p)
	}

	if err := errors.Join(errs...); err != nil {
		return keySource{}, err
	}

	if len(providers) == 0 {
		return source, nil
	}

	var listeners []keyListener
	if logger != nil {
		l, err := clorthozap.NewListener(clorthozap.WithLogger(logger))
		if err != nil {
			return keySource{}, err
		}

		listeners = append(listeners, l)
	}

	if factory != nil {
		l, err := clorthometrics.NewListener(clorthometrics.WithFactory(factory))
		if err != nil {
			return keySource{}, err
		}

		listeners = append(listeners, l)
	}

	for _, l := range listeners {
		for _, p := range source.KeySets {
			p.AddListener(l)
		}

		for _, p := range perKeys {
			p.AddListener(l)
		}
	}

	source.Provider = defaultKeyIDProvider{id: defaultKeyID, next: providers}
	return source, nil
}

func isHTTPURI(uri string) bool {
	u, err := url.Parse(uri)
	if err != nil {
		return false
	}

	return u.Scheme == "http" || u.Scheme == "https"
}

// newKeyHTTPClient builds the client keys are fetched with.  Keys come from
// the configured URI and nowhere else, so redirects are not followed.
func newKeyHTTPClient(cfg KeyClientConfig) *http.Client {
	if cfg.ClientTimeout <= 0 {
		cfg.ClientTimeout = defaultKeyClientTimeout
	}

	if cfg.NetDialerTimeout <= 0 {
		cfg.NetDialerTimeout = defaultKeyDialerTimeout
	}

	return &http.Client{
		Timeout: cfg.ClientTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			DialContext:     (&net.Dialer{Timeout: cfg.NetDialerTimeout}).DialContext,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
	}
}

// startKeySets starts each provider and waits until every source has completed
// a successful initial load. The returned function stops all started providers.
func startKeySets(keySets []*clortho.KeySetProvider, startupTimeout time.Duration) (func(context.Context) error, error) {
	if len(keySets) == 0 {
		return func(context.Context) error { return nil }, nil
	}

	if startupTimeout <= 0 {
		startupTimeout = defaultKeyStartupTimeout
	}

	started := make([]*clortho.KeySetProvider, 0, len(keySets))
	stop := func(ctx context.Context) error {
		var errs []error
		for i := len(started) - 1; i >= 0; i-- {
			if err := started[i].Stop(ctx); err != nil {
				errs = append(errs, fmt.Errorf("stop key set provider %d: %w", i, err))
			}
		}
		return errors.Join(errs...)
	}

	for i, keySet := range keySets {
		if err := keySet.Start(context.Background()); err != nil {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), startupTimeout)
			stopErr := stop(cleanupCtx)
			cancel()
			if stopErr != nil {
				return nil, errors.Join(fmt.Errorf("start key set provider %d: %w", i, err), stopErr)
			}
			return nil, fmt.Errorf("start key set provider %d: %w", i, err)
		}
		started = append(started, keySet)
	}

	readyCtx, cancel := context.WithTimeout(context.Background(), startupTimeout)
	defer cancel()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()

	for {
		ready := true
		for _, keySet := range started {
			for _, status := range keySet.Status() {
				if status.LastRetrieved.IsZero() {
					ready = false
					break
				}
			}
			if !ready {
				break
			}
		}
		if ready {
			return stop, nil
		}

		select {
		case <-readyCtx.Done():
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), startupTimeout)
			stopErr := stop(cleanupCtx)
			cleanupCancel()
			if stopErr != nil {
				return nil, errors.Join(fmt.Errorf("key sets were not ready before startup timeout: %w", readyCtx.Err()), stopErr)
			}
			return nil, fmt.Errorf("key sets were not ready before startup timeout: %w", readyCtx.Err())
		case <-ticker.C:
		}
	}
}

// combinedKeyProvider presents several providers as one.  It asks each in turn
// and stops at the first that offers a key.
type combinedKeyProvider []jws.KeyProvider

func (c combinedKeyProvider) FetchKeys(ctx context.Context, sink jws.KeySink, sig *jws.Signature, msg *jws.Message) error {
	errs := make([]error, 0, len(c))
	for _, provider := range c {
		offers := offerCounter{sink: sink}
		err := provider.FetchKeys(ctx, &offers, sig, msg)
		if offers.count > 0 {
			return nil
		}

		errs = append(errs, err)
	}

	return errors.Join(errs...)
}

// offerCounter passes keys through to a sink and counts them.
type offerCounter struct {
	sink  jws.KeySink
	count int
}

func (o *offerCounter) Key(alg jwa.SignatureAlgorithm, key any) {
	o.count++
	o.sink.Key(alg, key)
}

// defaultKeyIDProvider asks for the key id when the token doesn't name one.
type defaultKeyIDProvider struct {
	id   string
	next jws.KeyProvider
}

func (p defaultKeyIDProvider) FetchKeys(ctx context.Context, sink jws.KeySink, sig *jws.Signature, msg *jws.Message) error {
	headers := sig.ProtectedHeaders()
	if headers != nil {
		if keyID, ok := headers.KeyID(); ok && keyID != "" {
			return p.next.FetchKeys(ctx, sink, sig, msg)
		}
	}

	named := jws.NewHeaders()
	if headers != nil {
		var err error
		if named, err = headers.Clone(); err != nil {
			return err
		}
	}

	if err := named.Set(jws.KeyIDKey, p.id); err != nil {
		return err
	}

	return p.next.FetchKeys(ctx, sink, jws.NewSignature().SetProtectedHeaders(named), msg)
}
