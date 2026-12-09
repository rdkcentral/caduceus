// SPDX-FileCopyrightText: 2026 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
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

	// defaultKeyDialerTimeout bounds connection establishment to a key server.
	defaultKeyDialerTimeout = 5 * time.Second
)

// KeyConfig is the jwtValidator.config section.  It keeps the layout of the
// clortho.Config that clortho removed in v0.5.
type KeyConfig struct {
	// Resolve is how a key is fetched when a token names one that isn't held.
	Resolve ResolveConfig

	// Refresh is how keys are fetched ahead of any token.
	Refresh RefreshConfig
}

// ResolveConfig configures fetching individual keys on demand.
type ResolveConfig struct {
	// Template is the URL a key is fetched from, with {keyID} where the key ID
	// goes.
	Template string

	// Timeout bounds a single fetch.  Defaults to 30s.
	Timeout time.Duration
}

// RefreshConfig configures fetching keys on a schedule.
type RefreshConfig struct {
	Sources []RefreshSource
}

// RefreshSource is one location keys are polled from.
type RefreshSource struct {
	// URI is a file path, or a file, http or https URI.
	URI string

	// Interval is the time between refreshes when the source gives no hint.
	Interval time.Duration

	// MinInterval is the shortest time between refreshes.
	MinInterval time.Duration

	// Jitter is the randomization factor applied to the interval, between 0.0
	// and 1.0, exclusive.
	Jitter float64
}

// Leeway is the buffer given to the time claims of a JWT to allow for clock
// skew, in seconds.  A negative value lengthens how long a token is accepted.
type Leeway struct {
	EXP int64 `json:"expLeeway"`
	NBF int64 `json:"nbfLeeway"`
	IAT int64 `json:"iatLeeway"`
}

// validators checks the exp, nbf and iat claims of a token with the leeway.
func (l Leeway) validators() []jwt.ValidateOption {
	withSkew := func(v jwt.Validator, seconds int64) jwt.ValidateOption {
		skew := -time.Duration(seconds) * time.Second
		return jwt.WithValidator(jwt.ValidatorFunc(func(ctx context.Context, token jwt.Token) error {
			return v.Validate(jwt.SetValidationCtxSkew(ctx, skew), token)
		}))
	}

	return []jwt.ValidateOption{
		jwt.WithResetValidators(true),
		withSkew(jwt.IsExpirationValid(), l.EXP),
		withSkew(jwt.IsNbfValid(), l.NBF),
		withSkew(jwt.IsIssuedAtValid(), l.IAT),
	}
}

// keySource is what newKeyProvider makes from a KeyConfig.
type keySource struct {
	// Provider supplies verification keys.  It is nil when the configuration
	// names no source of keys.
	Provider jws.KeyProvider

	// KeySet polls the refresh sources.  It is nil when there are none.
	KeySet *clortho.KeySetProvider
}

// newKeyProvider builds the providers for cfg.  Keys that are refreshed on a
// schedule are asked for first, since a token can't make them send a request,
// and then the key is fetched on demand.  A token without a key ID is verified
// with the key defaultKeyID.
func newKeyProvider(cfg KeyConfig, logger *zap.Logger, factory *touchstone.Factory) (keySource, error) {
	var (
		source    keySource
		providers combinedKeyProvider
		listeners []interface {
			clortho.Listener
			clortho.FetchListener
		}
	)

	if len(cfg.Refresh.Sources) > 0 {
		client := newKeyHTTPClient(defaultKeyClientTimeout)
		setConfig := clortho.KeySetConfig{Sources: make([]clortho.RefreshSource, 0, len(cfg.Refresh.Sources))}
		for _, s := range cfg.Refresh.Sources {
			rs := clortho.RefreshSource{
				URI:                s.URI,
				RefreshInterval:    s.Interval,
				MinRefreshInterval: s.MinInterval,
				JitterPercentage:   s.Jitter * 100,
			}
			if isHTTPURI(s.URI) {
				rs.Client = client
			}
			setConfig.Sources = append(setConfig.Sources, rs)
		}

		keySet, err := clortho.NewKeySetProvider(setConfig)
		if err != nil {
			return source, err
		}

		source.KeySet = keySet
		providers = append(providers, keySet)
	}

	var perKey *clortho.PerKeyProvider
	if cfg.Resolve.Template != "" {
		timeout := cfg.Resolve.Timeout
		if timeout <= 0 {
			timeout = defaultKeyClientTimeout
		}

		var err error
		perKey, err = clortho.NewPerKeyProvider(clortho.PerKeyConfig{
			Template: cfg.Resolve.Template,
			Client:   newKeyHTTPClient(timeout),
		})
		if err != nil {
			return source, err
		}

		providers = append(providers, perKey)
	}

	if len(providers) == 0 {
		return source, nil
	}

	if logger != nil {
		l, err := clorthozap.NewListener(clorthozap.WithLogger(logger))
		if err != nil {
			return source, err
		}

		listeners = append(listeners, l)
	}

	if factory != nil {
		l, err := clorthometrics.NewListener(clorthometrics.WithFactory(factory))
		if err != nil {
			return source, err
		}

		listeners = append(listeners, l)
	}

	for _, l := range listeners {
		if source.KeySet != nil {
			source.KeySet.AddListener(l)
		}

		if perKey != nil {
			perKey.AddListener(l)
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
func newKeyHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			DialContext:     (&net.Dialer{Timeout: defaultKeyDialerTimeout}).DialContext,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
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
