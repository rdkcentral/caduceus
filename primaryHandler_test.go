// SPDX-FileCopyrightText: 2023 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt"
	"github.com/gorilla/mux"
	metricdto "github.com/prometheus/client_model/go"
	"github.com/rdkcentral/clortho"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/rdkcentral/sallust"
	"github.com/rdkcentral/touchstone"
	"github.com/rdkcentral/webpa-common/v2/adapter"

	// nolint:staticcheck
	"github.com/rdkcentral/webpa-common/v2/xmetrics"
)

func TestNewPrimaryHandler(t *testing.T) {
	var (
		l                  = adapter.DefaultLogger().Logger
		viper              = viper.New()
		sw                 = &ServerHandler{}
		expectedAuthHeader = []string{"Basic xxxxxxx"}
	)
	require := require.New(t)
	r, err := xmetrics.NewRegistry(nil)
	require.NoError(err)
	cfg := touchstone.Config{
		DefaultNamespace: "n",
		DefaultSubsystem: "s",
	}
	_, pr, err := touchstone.New(cfg)
	require.NoError(err)

	tf := touchstone.NewFactory(cfg, sallust.Default(), pr)
	require.NotNil(tf)

	viper.Set("authHeader", expectedAuthHeader)
	_, stopKeySets, err := NewPrimaryHandler(l, viper, r, tf, sw, mux.NewRouter(), true)
	if err != nil {
		t.Fatalf("NewPrimaryHandler failed: %v", err)
	}
	require.NoError(stopKeySets(context.Background()))

}

func TestAuthenticationCompatibility(t *testing.T) {
	config := viper.New()
	config.Set("authHeader", []string{base64.StdEncoding.EncodeToString([]byte("client:secret"))})
	router, _ := authenticationTestRouter(t, config)
	for _, version := range []string{"v3", "v4"} {
		for _, test := range []struct {
			name   string
			auth   string
			status int
		}{
			{name: "valid basic", auth: "Basic " + base64.StdEncoding.EncodeToString([]byte("client:secret")), status: http.StatusNoContent},
			{name: "invalid basic", auth: "Basic " + base64.StdEncoding.EncodeToString([]byte("client:wrong")), status: http.StatusUnauthorized},
			{name: "missing auth", status: http.StatusUnauthorized},
			{name: "malformed basic", auth: "Basic !!!", status: http.StatusUnauthorized},
			{name: "unsupported scheme", auth: "Digest token", status: http.StatusUnauthorized},
			{name: "malformed header", auth: "Bearer", status: http.StatusBadRequest},
		} {
			t.Run(version+"/"+test.name, func(t *testing.T) {
				request := httptest.NewRequest(http.MethodPost, "/api/"+version+"/notify", nil)
				if test.auth != "" {
					request.Header.Set("Authorization", test.auth)
				}
				response := httptest.NewRecorder()
				router.ServeHTTP(response, request)
				expectedStatus := test.status
				if version == "v3" && expectedStatus == http.StatusUnauthorized {
					expectedStatus = http.StatusForbidden
				} else if version == "v4" && expectedStatus == http.StatusBadRequest {
					expectedStatus = http.StatusUnauthorized
				}
				require.Equal(t, expectedStatus, response.Code)
				if version == "v4" && expectedStatus == http.StatusUnauthorized {
					require.Equal(t, "Bearer", response.Header().Get("WWW-Authenticate"))
				} else {
					require.Empty(t, response.Header().Get("WWW-Authenticate"))
				}
				require.Empty(t, response.Body.String())
			})
		}
	}
}

func authenticationTestRouter(t *testing.T, config *viper.Viper) (*mux.Router, xmetrics.Registry) {
	t.Helper()
	registry, err := xmetrics.NewRegistry(nil, authCapabilitiesMetrics, authValidationMetrics)
	require.NoError(t, err)
	metricConfig := touchstone.Config{DefaultNamespace: "n", DefaultSubsystem: "s"}
	_, prometheusRegistry, err := touchstone.New(metricConfig)
	require.NoError(t, err)
	factory := touchstone.NewFactory(metricConfig, sallust.Default(), prometheusRegistry)
	chain, stopKeySets, err := authenticationMiddleware(config, adapter.DefaultLogger().Logger, registry, factory)
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		require.NoError(t, stopKeySets(ctx))
	})
	router := mux.NewRouter()
	router.Handle("/api/{version:v3|v4}/notify", chain.ThenFunc(func(response http.ResponseWriter, request *http.Request) {
		response.WriteHeader(http.StatusNoContent)
	}))
	return router, registry
}

func TestJWTAuthenticationCompatibility(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	wrongKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	publicKey := map[string]interface{}{
		"kty": "RSA", "kid": defaultKeyID,
		"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}
	keyServer := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/"+defaultKeyID {
			response.WriteHeader(http.StatusNotFound)
			return
		}
		response.Header().Set("Content-Type", "application/json")
		json.NewEncoder(response).Encode(publicKey)
	}))
	t.Cleanup(keyServer.Close)
	now := time.Now().Unix()
	for _, test := range []struct {
		name       string
		mode       string
		claims     jwt.MapClaims
		skew       time.Duration
		method     jwt.SigningMethod
		wrongKey   bool
		omitKeyID  bool
		unknownKey bool
		status     int
		reason     string
	}{
		{name: "valid", mode: "enforce", status: http.StatusNoContent},
		{name: "rsa pss", mode: "enforce", method: jwt.SigningMethodPS256, status: http.StatusNoContent},
		{name: "default key ID", mode: "enforce", omitKeyID: true, status: http.StatusNoContent},
		{name: "unknown key", unknownKey: true, status: http.StatusUnauthorized},
		{name: "bad signature", mode: "monitor", wrongKey: true, status: http.StatusUnauthorized},
		{name: "unsigned token", method: jwt.SigningMethodNone, status: http.StatusUnauthorized},
		{name: "expired", claims: jwt.MapClaims{"exp": now - 60}, status: http.StatusUnauthorized},
		{name: "not yet valid", claims: jwt.MapClaims{"nbf": now + 60}, status: http.StatusUnauthorized},
		{name: "future issued at", claims: jwt.MapClaims{"iat": now + 60}, status: http.StatusUnauthorized},
		{name: "expiry skew", claims: jwt.MapClaims{"exp": now - 60}, skew: 2 * time.Minute, status: http.StatusNoContent},
		{name: "not before skew", claims: jwt.MapClaims{"nbf": now + 60}, skew: 2 * time.Minute, status: http.StatusNoContent},
		{name: "issued at skew", claims: jwt.MapClaims{"iat": now + 60}, skew: 2 * time.Minute, status: http.StatusNoContent},
		{name: "missing principal", claims: jwt.MapClaims{"sub": nil}, status: http.StatusUnauthorized},
		{name: "empty principal", claims: jwt.MapClaims{"sub": ""}, status: http.StatusForbidden},
		{name: "disabled capabilities", claims: jwt.MapClaims{"capabilities": nil, "allowedResources": nil}, status: http.StatusNoContent},
		{name: "monitor missing capabilities", mode: "monitor", claims: jwt.MapClaims{"capabilities": nil}, status: http.StatusNoContent, reason: "empty_capabilities_list"},
		{name: "enforce missing capabilities", mode: "enforce", claims: jwt.MapClaims{"capabilities": nil}, status: http.StatusForbidden, reason: "empty_capabilities_list"},
		{name: "empty capabilities", mode: "enforce", claims: jwt.MapClaims{"capabilities": []string{}}, status: http.StatusForbidden, reason: "empty_capabilities_list"},
		{name: "missing partners", mode: "enforce", claims: jwt.MapClaims{"allowedResources": nil}, status: http.StatusForbidden, reason: "undetermined_partner_ID"},
		{name: "monitor missing partners", mode: "monitor", claims: jwt.MapClaims{"allowedResources": nil}, status: http.StatusNoContent, reason: "undetermined_partner_ID"},
		{name: "wrong endpoint", mode: "enforce", claims: jwt.MapClaims{"capabilities": []string{"xmidt:^other$:post"}}, status: http.StatusForbidden, reason: "no_capabilities_match"},
		{name: "wrong method", mode: "enforce", claims: jwt.MapClaims{"capabilities": []string{"xmidt:^notify$:get"}}, status: http.StatusForbidden, reason: "no_capabilities_match"},
		{name: "invalid regex", mode: "enforce", claims: jwt.MapClaims{"capabilities": []string{"xmidt:[:post"}}, status: http.StatusForbidden, reason: "no_capabilities_match"},
		{name: "unanchored capability", mode: "enforce", claims: jwt.MapClaims{"capabilities": []string{"xmidt:notify:post"}}, status: http.StatusNoContent},
		{name: "all methods", mode: "enforce", claims: jwt.MapClaims{"capabilities": []string{"xmidt:^notify$:all"}}, status: http.StatusNoContent},
		{name: "monitor mismatch", mode: "monitor", claims: jwt.MapClaims{"capabilities": []string{"xmidt:other:post"}}, status: http.StatusNoContent, reason: "no_capabilities_match"},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := viper.New()
			config.Set("jwtValidator.config.perKeys", []map[string]interface{}{{"template": keyServer.URL + "/{keyID}"}})
			config.Set("capabilityCheck", CapabilityConfig{Type: test.mode, Prefix: "xmidt:", AcceptAllMethod: "all", EndpointBuckets: []string{"notify\\b"}})
			if test.skew > 0 {
				config.Set("jwtValidator.acceptableSkew", test.skew)
			}
			router, registry := authenticationTestRouter(t, config)
			claims := jwt.MapClaims{
				"sub": "client", "exp": now + 3600, "nbf": now - 60, "iat": now - 60,
				"capabilities":     []string{"xmidt:^notify$:post"},
				"allowedResources": map[string]interface{}{"allowedPartners": []string{"partner"}},
			}
			for claim, value := range test.claims {
				if value == nil {
					delete(claims, claim)
				} else {
					claims[claim] = value
				}
			}
			method := test.method
			if method == nil {
				method = jwt.SigningMethodRS256
			}
			token := jwt.NewWithClaims(method, claims)
			if !test.omitKeyID {
				token.Header["kid"] = defaultKeyID
			}
			if test.unknownKey {
				token.Header["kid"] = "unknown"
			}
			var signingKey interface{} = key
			if test.wrongKey {
				signingKey = wrongKey
			} else if method == jwt.SigningMethodNone {
				signingKey = jwt.UnsafeAllowNoneSignatureType
			}
			signed, err := token.SignedString(signingKey)
			require.NoError(t, err)
			for _, version := range []string{"v3", "v4"} {
				request := httptest.NewRequest(http.MethodPost, "/api/"+version+"/notify", nil)
				request.Header.Set("Authorization", "Bearer "+signed)
				response := httptest.NewRecorder()
				router.ServeHTTP(response, request)
				expectedStatus := test.status
				if version == "v3" && expectedStatus == http.StatusUnauthorized {
					expectedStatus = http.StatusForbidden
				}
				require.Equal(t, expectedStatus, response.Code, version)
				if version == "v4" && expectedStatus == http.StatusUnauthorized {
					require.Equal(t, "Bearer", response.Header().Get("WWW-Authenticate"))
				} else {
					require.Empty(t, response.Header().Get("WWW-Authenticate"))
				}
				require.Empty(t, response.Body.String())
			}
			outcome := "Accepted"
			switch test.status {
			case http.StatusUnauthorized:
				outcome = "parse_failed"
			case http.StatusForbidden:
				outcome = "checks_failed"
			}
			var metric metricdto.Metric
			require.NoError(t, registry.NewCounterVec("auth_validation").WithLabelValues(outcome).Write(&metric))
			require.Equal(t, float64(2), metric.GetCounter().GetValue())
			if test.mode != "" && test.status != http.StatusUnauthorized {
				capabilityOutcome := "accepted"
				if test.status == http.StatusForbidden {
					capabilityOutcome = "rejected"
				}
				partner, endpoint := "partner", "notify\\b"
				if test.reason == "undetermined_partner_ID" {
					partner, endpoint = "", ""
				}
				require.NoError(t, registry.NewCounterVec("auth_capability_check").WithLabelValues(capabilityOutcome, test.reason, "client", partner, endpoint).Write(&metric))
				require.Equal(t, float64(2), metric.GetCounter().GetValue())
			}
		})
	}
}

func TestJWTRefreshSource(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keySet, err := json.Marshal(map[string]interface{}{"keys": []map[string]interface{}{{
		"kty": "RSA", "kid": "refreshed", "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}}})
	require.NoError(t, err)
	keyFile := filepath.Join(t.TempDir(), "keys.jwk")
	require.NoError(t, os.WriteFile(keyFile, keySet, 0o600))

	config := viper.New()
	config.Set("jwtValidator.config.keySets", []map[string]interface{}{{"sources": []map[string]interface{}{{"uri": keyFile, "refreshInterval": "1h"}}}})
	router, registry := authenticationTestRouter(t, config)

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"sub": "client", "exp": time.Now().Add(time.Hour).Unix()})
	token.Header["kid"] = "refreshed"
	signed, err := token.SignedString(key)
	require.NoError(t, err)

	request := httptest.NewRequest(http.MethodPost, "/api/v4/notify", nil)
	request.Header.Set("Authorization", "Bearer "+signed)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	require.Equal(t, http.StatusNoContent, response.Code)

	var metric metricdto.Metric
	require.NoError(t, registry.NewCounterVec("auth_validation").WithLabelValues("Accepted").Write(&metric))
	require.GreaterOrEqual(t, metric.GetCounter().GetValue(), float64(1))
}

func TestKeySetStartupWaitsForInitialRefresh(t *testing.T) {
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }

	entered := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case entered <- struct{}{}:
		default:
		}
		select {
		case <-release:
			_, _ = w.Write([]byte(`{"keys":[]}`))
		case <-r.Context().Done():
		}
	}))
	defer func() {
		unblock()
		server.Close()
	}()

	source, err := newKeyProvider(KeyConfig{
		Client: KeyClientConfig{ClientTimeout: time.Second},
		KeySets: []clortho.KeySetConfig{{
			Sources: []clortho.RefreshSource{{URI: server.URL, RefreshInterval: time.Hour}},
		}},
	}, nil, nil)
	require.NoError(t, err)

	type startResult struct {
		stop func(context.Context) error
		err  error
	}
	started := make(chan startResult, 1)
	go func() {
		stop, err := startKeySets(source.KeySets, time.Second)
		started <- startResult{stop: stop, err: err}
	}()

	select {
	case <-entered:
	case <-time.After(time.Second):
		require.FailNow(t, "key-set source was not fetched")
	}

	select {
	case result := <-started:
		unblock()
		if result.stop != nil {
			_ = result.stop(context.Background())
		}
		require.FailNow(t, "startup returned before the initial key-set load completed")
	case <-time.After(50 * time.Millisecond):
	}

	unblock()
	select {
	case result := <-started:
		require.NoError(t, result.err)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		require.NoError(t, result.stop(ctx))
	case <-time.After(time.Second):
		require.FailNow(t, "startup did not complete after the key-set source responded")
	}
}

func TestKeySetStartupTimeoutStopsRefresh(t *testing.T) {
	requestCanceled := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
		close(requestCanceled)
	}))
	defer server.Close()

	source, err := newKeyProvider(KeyConfig{
		Client: KeyClientConfig{ClientTimeout: time.Second},
		KeySets: []clortho.KeySetConfig{{
			Sources: []clortho.RefreshSource{{URI: server.URL, RefreshInterval: time.Hour}},
		}},
	}, nil, nil)
	require.NoError(t, err)

	_, err = startKeySets(source.KeySets, 50*time.Millisecond)
	require.Error(t, err)
	select {
	case <-requestCanceled:
	case <-time.After(time.Second):
		require.FailNow(t, "key-set fetch was not canceled after startup timed out")
	}
}

func TestBasicCredentialsNotLogged(t *testing.T) {
	const password = "s3cr3t-password"
	valid := base64.StdEncoding.EncodeToString([]byte("client:" + password))
	noPassword := base64.StdEncoding.EncodeToString([]byte("nocolon" + password))
	malformed := "!!!" + password

	config := viper.New()
	config.Set("authHeader", []string{valid, malformed, noPassword})
	registry, err := xmetrics.NewRegistry(nil, authCapabilitiesMetrics, authValidationMetrics)
	require.NoError(t, err)

	core, logs := observer.New(zap.DebugLevel)
	_, stopKeySets, err := authenticationMiddleware(config, zap.New(core), registry, nil)
	require.NoError(t, err)
	require.NoError(t, stopKeySets(context.Background()))

	// a bad entry is reported by its position in the list
	// render each entry as the logger would, so that every kind of field,
	// including raw bytes, is checked as the text it logs
	encoder := zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig())
	var positions []int64
	for _, entry := range logs.All() {
		line, err := encoder.EncodeEntry(entry.Entry, entry.Context)
		require.NoError(t, err)
		for _, secret := range []string{password, valid, noPassword, malformed} {
			require.NotContains(t, line.String(), secret)
		}

		for _, field := range entry.Context {
			if field.Key == "position" {
				positions = append(positions, field.Integer)
			}
		}
	}
	require.Equal(t, []int64{1, 2}, positions)
}

func TestInvalidKeyConfig(t *testing.T) {
	config := viper.New()
	config.Set("jwtValidator.config.perKeys", []map[string]interface{}{{"template": "ftp://keys.example.com/{keyID}"}})
	registry, err := xmetrics.NewRegistry(nil, authCapabilitiesMetrics, authValidationMetrics)
	require.NoError(t, err)
	_, _, err = authenticationMiddleware(config, adapter.DefaultLogger().Logger, registry, nil)
	require.Error(t, err)
}

func TestDeterminePartnerMetric(t *testing.T) {
	for name, test := range map[string]struct {
		partners []string
		expected string
	}{
		"none":             {nil, "none"},
		"one":              {[]string{"comcast"}, "comcast"},
		"only wildcard":    {[]string{"*"}, "wildcard"},
		"wildcard in many": {[]string{"comcast", "*"}, "wildcard"},
		"many":             {[]string{"comcast", "sky"}, "many"},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, test.expected, determinePartnerMetric(test.partners))
		})
	}
}
