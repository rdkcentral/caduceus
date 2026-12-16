// SPDX-FileCopyrightText: 2025 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestRetryDoer(t *testing.T) {
	tests := []struct {
		name         string
		statuses     []int
		retries      int
		expectStatus int
		expectCalls  int
	}{
		{"retries then succeeds", []int{429, 504, 200}, 3, 200, 3},
		{"no retry on success", []int{200}, 3, 200, 1},
		{"no retry on other status", []int{500}, 3, 500, 1},
		{"exhausted returns last response", []int{429, 429, 429, 429}, 2, 429, 3},
		{"retries disabled", []int{429}, 0, 429, 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var bodies, urls []string
			next := func(r *http.Request) (*http.Response, error) {
				b, _ := io.ReadAll(r.Body)
				bodies = append(bodies, string(b))
				urls = append(urls, r.URL.String())
				return &http.Response{StatusCode: tc.statuses[len(bodies)-1], Body: http.NoBody}, nil
			}
			retries := 0
			// Each test closes the returned response body.
			//nolint:bodyclose
			doer := retryDoer(zap.NewNop(), tc.retries, time.Millisecond, func(r *http.Request) {
				retries++
				r.URL.Path = "/next"
			}, next)

			req, err := http.NewRequest(http.MethodPost, "http://example.com/first", bytes.NewReader([]byte("payload")))
			require.NoError(t, err)

			resp, err := doer(req)
			require.NoError(t, err)
			defer resp.Body.Close()
			assert.Equal(t, tc.expectStatus, resp.StatusCode)
			assert.Len(t, bodies, tc.expectCalls)
			assert.Equal(t, tc.expectCalls-1, retries)
			for _, b := range bodies {
				assert.Equal(t, "payload", b)
			}
			if tc.expectCalls > 1 {
				assert.Equal(t, "http://example.com/next", urls[tc.expectCalls-1])
			}
		})
	}
}

func TestRetryDoerUpdatesHostForAlternateDestination(t *testing.T) {
	firstHost := make(chan string, 1)
	firstServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		firstHost <- r.Host
		time.Sleep(200 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer firstServer.Close()
	alternateHost := make(chan string, 1)
	alternateServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		alternateHost <- r.Host
		w.WriteHeader(http.StatusOK)
	}))
	defer alternateServer.Close()

	firstURL, err := url.Parse(firstServer.URL)
	require.NoError(t, err)
	alternateURL, err := url.Parse(alternateServer.URL)
	require.NoError(t, err)
	request, err := http.NewRequest(http.MethodPost, firstServer.URL+"/webhook", bytes.NewReader([]byte("payload")))
	require.NoError(t, err)
	request.Host = firstURL.Host

	client := &http.Client{Timeout: 50 * time.Millisecond}
	// This test closes the returned response body.
	//nolint:bodyclose
	doer := retryDoer(zap.NewNop(), 1, time.Millisecond, func(request *http.Request) {
		request.URL.Scheme = alternateURL.Scheme
		request.URL.Host = alternateURL.Host
	}, client.Do)

	response, err := doer(request)
	require.NoError(t, err)
	defer response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode)
	assert.Equal(t, firstURL.Host, <-firstHost)
	assert.Equal(t, alternateURL.Host, <-alternateHost)
	assert.NoError(t, request.Context().Err())
}

func TestRetryDoerRetriesPerAttemptDeadline(t *testing.T) {
	attempts := 0
	next := func(*http.Request) (*http.Response, error) {
		attempts++
		if attempts == 1 {
			return nil, context.DeadlineExceeded
		}
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	}
	// This test closes the returned response body.
	//nolint:bodyclose
	doer := retryDoer(zap.NewNop(), 1, time.Millisecond, func(*http.Request) {}, next)
	request, err := http.NewRequest(http.MethodGet, "http://example.com", nil)
	require.NoError(t, err)

	response, err := doer(request)
	require.NoError(t, err)
	defer response.Body.Close()
	assert.Equal(t, http.StatusOK, response.StatusCode)
	assert.Equal(t, 2, attempts)
}
