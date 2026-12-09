// SPDX-FileCopyrightText: 2026 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// This file replaces the bascule/acquire package, which bascule v1 no longer
// has.  The configuration layout and behavior are unchanged.

var errEmptyCredentials = errors.New("Empty credentials are not valid")

// Acquirer gets an Authorization value to add to an http request.  The value
// is the auth type, a space, and then the credentials: '[AuthType] [AuthValue]'.
type Acquirer interface {
	Acquire() (string, error)
}

// DefaultAcquirer is a no-op Acquirer.
type DefaultAcquirer struct{}

func (*DefaultAcquirer) Acquire() (string, error) {
	return "", nil
}

// addAuth sets the Authorization header of r to the value the acquirer gives.
func addAuth(r *http.Request, acquirer Acquirer) error {
	if r == nil {
		return errors.New("can't add authorization to nil request")
	}

	if acquirer == nil {
		return errors.New("acquirer is undefined")
	}

	auth, err := acquirer.Acquire()
	if err != nil {
		return fmt.Errorf("failed to acquire auth for request: %w", err)
	}

	if auth != "" {
		r.Header.Set("Authorization", auth)
	}

	return nil
}

// FixedValueAcquirer is an Acquirer with a constant authorization value.
type FixedValueAcquirer struct {
	authValue string
}

func (f *FixedValueAcquirer) Acquire() (string, error) {
	return f.authValue, nil
}

// NewFixedAuthAcquirer returns a FixedValueAcquirer for authValue.
func NewFixedAuthAcquirer(authValue string) (*FixedValueAcquirer, error) {
	if authValue == "" {
		return nil, errEmptyCredentials
	}

	return &FixedValueAcquirer{authValue: authValue}, nil
}

// TokenParser extracts a bearer token from a response body.
type TokenParser func([]byte) (string, error)

// ParseExpiration extracts the expiration of a bearer token from a response body.
type ParseExpiration func([]byte) (time.Time, error)

// RemoteBearerTokenAcquirerOptions configures a RemoteBearerTokenAcquirer.
type RemoteBearerTokenAcquirerOptions struct {
	AuthURL        string            `json:"authURL"`
	Timeout        time.Duration     `json:"timeout"`
	Buffer         time.Duration     `json:"buffer"`
	RequestHeaders map[string]string `json:"requestHeaders"`

	GetToken      TokenParser
	GetExpiration ParseExpiration
}

// SimpleBearer is the response body the default parsers expect.
type SimpleBearer struct {
	ExpiresInSeconds float64 `json:"expires_in"`
	Token            string  `json:"serviceAccessToken"`
}

func defaultTokenParser(data []byte) (string, error) {
	var bearer SimpleBearer
	if err := json.Unmarshal(data, &bearer); err != nil {
		return "", fmt.Errorf("unable to parse bearer token: %w", err)
	}

	return bearer.Token, nil
}

func defaultExpirationParser(data []byte) (time.Time, error) {
	var bearer SimpleBearer
	if err := json.Unmarshal(data, &bearer); err != nil {
		return time.Time{}, fmt.Errorf("unable to parse bearer token expiration: %w", err)
	}

	return time.Now().Add(time.Duration(bearer.ExpiresInSeconds) * time.Second), nil
}

// RemoteBearerTokenAcquirer fetches bearer tokens from a remote location and
// caches each one until shortly before it expires.
type RemoteBearerTokenAcquirer struct {
	options             RemoteBearerTokenAcquirerOptions
	authValue           string
	authValueExpiration time.Time
	httpClient          *http.Client
	lock                sync.RWMutex
}

// NewRemoteBearerTokenAcquirer returns a RemoteBearerTokenAcquirer for options.
func NewRemoteBearerTokenAcquirer(options RemoteBearerTokenAcquirerOptions) (*RemoteBearerTokenAcquirer, error) {
	if options.Timeout <= 0 {
		return nil, errors.New("bearer token timeout must be positive")
	}

	if options.Buffer <= 0 {
		return nil, errors.New("bearer token buffer must be positive")
	}

	u, err := url.Parse(options.AuthURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("bearer token auth URL must be an absolute http or https URL")
	}

	if options.GetToken == nil {
		options.GetToken = defaultTokenParser
	}

	if options.GetExpiration == nil {
		options.GetExpiration = defaultExpirationParser
	}

	return &RemoteBearerTokenAcquirer{
		options:             options,
		authValueExpiration: time.Now(),
		httpClient: &http.Client{
			Timeout: options.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// Acquire returns the cached token or, if it is near its expiry time, asks the
// server for a new one.
func (acquirer *RemoteBearerTokenAcquirer) Acquire() (string, error) {
	acquirer.lock.RLock()
	if time.Now().Add(acquirer.options.Buffer).Before(acquirer.authValueExpiration) {
		defer acquirer.lock.RUnlock()
		return acquirer.authValue, nil
	}
	acquirer.lock.RUnlock()

	acquirer.lock.Lock()
	defer acquirer.lock.Unlock()

	// another caller may have fetched a token while this one waited for the lock
	if time.Now().Add(acquirer.options.Buffer).Before(acquirer.authValueExpiration) {
		return acquirer.authValue, nil
	}

	req, err := http.NewRequest(http.MethodGet, acquirer.options.AuthURL, nil)
	if err != nil {
		return "", fmt.Errorf("failed to create new request for Bearer: %w", err)
	}

	for key, value := range acquirer.options.RequestHeaders {
		req.Header.Set(key, value)
	}

	resp, err := acquirer.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("error making request to '%v' to acquire bearer token: %w", acquirer.options.AuthURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("received non 200 code acquiring Bearer: code %v", resp.Status)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("error reading HTTP response body: %w", err)
	}

	token, err := acquirer.options.GetToken(body)
	if err != nil {
		return "", fmt.Errorf("error parsing bearer token from http response body: %w", err)
	}

	expiration, err := acquirer.options.GetExpiration(body)
	if err != nil {
		return "", fmt.Errorf("error parsing bearer token expiration from http response body: %w", err)
	}

	acquirer.authValue, acquirer.authValueExpiration = "Bearer "+token, expiration
	return acquirer.authValue, nil
}
