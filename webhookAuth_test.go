// SPDX-FileCopyrightText: 2025 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func signedJWT(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	signed, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte("key"))
	require.NoError(t, err)
	return signed
}

func TestNewJWTAcquireParser(t *testing.T) {
	for _, parserType := range []string{"", "simple"} {
		parser, err := newJWTAcquireParser(parserType)
		require.NoError(t, err)
		assert.Nil(t, parser.token, parserType)
		assert.Nil(t, parser.expiration, parserType)
	}

	parser, err := newJWTAcquireParser("raw")
	require.NoError(t, err)
	assert.NotNil(t, parser.token)
	assert.NotNil(t, parser.expiration)

	_, err = newJWTAcquireParser("other")
	assert.Error(t, err)
}

func TestRawTokenParser(t *testing.T) {
	token, err := rawTokenParser([]byte("abc.def.ghi"))
	require.NoError(t, err)
	assert.Equal(t, "abc.def.ghi", token)
}

func TestRawTokenExpirationParser(t *testing.T) {
	expiry := time.Now().Add(time.Hour).Unix()

	t.Run("valid", func(t *testing.T) {
		exp, err := rawTokenExpirationParser([]byte(signedJWT(t, jwt.MapClaims{"exp": expiry})))
		require.NoError(t, err)
		assert.Equal(t, time.Unix(expiry, 0), exp)
	})

	t.Run("expired tokens still parse", func(t *testing.T) {
		past := time.Now().Add(-time.Hour).Unix()
		exp, err := rawTokenExpirationParser([]byte(signedJWT(t, jwt.MapClaims{"exp": past})))
		require.NoError(t, err)
		assert.Equal(t, time.Unix(past, 0), exp)
	})

	t.Run("not a jwt", func(t *testing.T) {
		_, err := rawTokenExpirationParser([]byte("garbage"))
		assert.Error(t, err)
	})

	t.Run("missing exp", func(t *testing.T) {
		_, err := rawTokenExpirationParser([]byte(signedJWT(t, jwt.MapClaims{"sub": "x"})))
		assert.ErrorIs(t, err, errMissingExpClaim)
	})

	t.Run("non numeric exp", func(t *testing.T) {
		_, err := rawTokenExpirationParser([]byte(signedJWT(t, jwt.MapClaims{"exp": "soon"})))
		assert.Error(t, err)
	})
}

func jwtOptionsFor(url string) RemoteBearerTokenAcquirerOptions {
	return RemoteBearerTokenAcquirerOptions{AuthURL: url, Buffer: time.Minute, Timeout: 5 * time.Second}
}

func TestArgusAcquirerSelection(t *testing.T) {
	t.Run("nothing configured", func(t *testing.T) {
		a, err := argusAcquirer("", ArgusAuth{})
		require.NoError(t, err)
		assert.IsType(t, &DefaultAcquirer{}, a)
	})

	t.Run("basic", func(t *testing.T) {
		a, err := argusAcquirer("", ArgusAuth{Basic: "Basic dXNlcjpwYXNz"})
		require.NoError(t, err)
		assert.IsType(t, &FixedValueAcquirer{}, a)
	})

	t.Run("jwt", func(t *testing.T) {
		a, err := argusAcquirer("raw", ArgusAuth{JWT: jwtOptionsFor("http://auth.example.com")})
		require.NoError(t, err)
		assert.IsType(t, &RemoteBearerTokenAcquirer{}, a)
	})

	t.Run("jwt wins over basic", func(t *testing.T) {
		a, err := argusAcquirer("", ArgusAuth{JWT: jwtOptionsFor("http://auth.example.com"), Basic: "Basic x"})
		require.NoError(t, err)
		assert.IsType(t, &RemoteBearerTokenAcquirer{}, a)
	})

	t.Run("incomplete jwt configuration errors instead of falling back", func(t *testing.T) {
		a, err := argusAcquirer("", ArgusAuth{
			JWT:   RemoteBearerTokenAcquirerOptions{AuthURL: "http://auth.example.com"},
			Basic: "Basic x",
		})
		require.Error(t, err)
		assert.Nil(t, a)
	})

	t.Run("zero buffer is invalid", func(t *testing.T) {
		options := jwtOptionsFor("http://auth.example.com")
		options.Buffer = 0
		_, err := argusAcquirer("", ArgusAuth{JWT: options})
		assert.Error(t, err)
	})

	t.Run("bad parser type", func(t *testing.T) {
		_, err := argusAcquirer("other", ArgusAuth{JWT: jwtOptionsFor("http://auth.example.com")})
		assert.Error(t, err)
		_, err = argusAuthDecorator("other", ArgusAuth{JWT: jwtOptionsFor("http://auth.example.com")})
		assert.Error(t, err)
	})

	t.Run("negative buffer", func(t *testing.T) {
		options := jwtOptionsFor("http://auth.example.com")
		options.Buffer = -time.Minute
		_, err := argusAcquirer("", ArgusAuth{JWT: options})
		assert.Error(t, err)
	})

	t.Run("missing timeout", func(t *testing.T) {
		_, err := argusAcquirer("", ArgusAuth{JWT: RemoteBearerTokenAcquirerOptions{
			AuthURL: "http://auth.example.com",
			Buffer:  time.Minute,
		}})
		assert.Error(t, err)
	})

	t.Run("invalid auth URL", func(t *testing.T) {
		options := jwtOptionsFor("ftp://auth.example.com")
		_, err := argusAcquirer("", ArgusAuth{JWT: options})
		assert.Error(t, err)
	})
}

func decorate(t *testing.T, parserType string, auth ArgusAuth) (*http.Request, error) {
	t.Helper()
	decorator, err := argusAuthDecorator(parserType, auth)
	require.NoError(t, err)
	request := httptest.NewRequest(http.MethodGet, "http://argus.example.com", nil)
	return request, decorator.Decorate(context.Background(), request)
}

func TestArgusAuthDecorator(t *testing.T) {
	t.Run("no auth adds no header", func(t *testing.T) {
		request, err := decorate(t, "", ArgusAuth{})
		require.NoError(t, err)
		assert.Empty(t, request.Header.Get("Authorization"))
	})

	t.Run("basic", func(t *testing.T) {
		request, err := decorate(t, "", ArgusAuth{Basic: "Basic dXNlcjpwYXNz"})
		require.NoError(t, err)
		assert.Equal(t, "Basic dXNlcjpwYXNz", request.Header.Get("Authorization"))
	})

	t.Run("raw jwt", func(t *testing.T) {
		token := signedJWT(t, jwt.MapClaims{"exp": time.Now().Add(time.Hour).Unix()})
		var requestHeader string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requestHeader = r.Header.Get("X-Client")
			w.Write([]byte(token))
		}))
		t.Cleanup(server.Close)

		options := jwtOptionsFor(server.URL)
		options.RequestHeaders = map[string]string{"X-Client": "caduceus"}
		request, err := decorate(t, "raw", ArgusAuth{JWT: options})
		require.NoError(t, err)
		assert.Equal(t, "Bearer "+token, request.Header.Get("Authorization"))
		assert.Equal(t, "caduceus", requestHeader)
	})

	t.Run("simple jwt", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Write([]byte(`{"serviceAccessToken":"abc","expires_in":3600}`))
		}))
		t.Cleanup(server.Close)

		request, err := decorate(t, "simple", ArgusAuth{JWT: jwtOptionsFor(server.URL)})
		require.NoError(t, err)
		assert.Equal(t, "Bearer abc", request.Header.Get("Authorization"))
	})

	t.Run("token endpoint failure", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		t.Cleanup(server.Close)

		_, err := decorate(t, "raw", ArgusAuth{JWT: jwtOptionsFor(server.URL)})
		assert.Error(t, err)
	})

	t.Run("token endpoint redirects are not followed", func(t *testing.T) {
		var targetRequests atomic.Int32
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			targetRequests.Add(1)
			w.Write([]byte(`{"serviceAccessToken":"abc","expires_in":3600}`))
		}))
		defer target.Close()

		redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusFound)
		}))
		defer redirect.Close()

		options := jwtOptionsFor(redirect.URL)
		options.RequestHeaders = map[string]string{"X-API-Key": "sensitive"}
		acquirer, err := NewRemoteBearerTokenAcquirer(options)
		require.NoError(t, err)
		_, err = acquirer.Acquire()
		require.Error(t, err)
		assert.Zero(t, targetRequests.Load())
	})

	t.Run("token is cached until near expiry", func(t *testing.T) {
		var requests atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			requests.Add(1)
			w.Write([]byte(`{"serviceAccessToken":"abc","expires_in":3600}`))
		}))
		t.Cleanup(server.Close)

		acquirer, err := argusAcquirer("simple", ArgusAuth{JWT: jwtOptionsFor(server.URL)})
		require.NoError(t, err)
		for range 3 {
			value, err := acquirer.Acquire()
			require.NoError(t, err)
			assert.Equal(t, "Bearer abc", value)
		}
		assert.Equal(t, int32(1), requests.Load())
	})

	t.Run("concurrent callers share one fetch", func(t *testing.T) {
		var requests atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			requests.Add(1)
			time.Sleep(50 * time.Millisecond)
			w.Write([]byte(`{"serviceAccessToken":"abc","expires_in":3600}`))
		}))
		t.Cleanup(server.Close)

		acquirer, err := argusAcquirer("simple", ArgusAuth{JWT: jwtOptionsFor(server.URL)})
		require.NoError(t, err)

		var wg sync.WaitGroup
		for range 10 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				value, err := acquirer.Acquire()
				assert.NoError(t, err)
				assert.Equal(t, "Bearer abc", value)
			}()
		}
		wg.Wait()
		assert.Equal(t, int32(1), requests.Load())
	})
}
