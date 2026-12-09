// SPDX-FileCopyrightText: 2025 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testCounter struct{ n float64 }

func (c *testCounter) Add(d float64) { c.n += d }

func TestRetryTransactor(t *testing.T) {
	var (
		bodies   []string
		urls     []string
		statuses = []int{http.StatusTooManyRequests, http.StatusGatewayTimeout, http.StatusOK}
		counter  = &testCounter{}
	)
	next := func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		urls = append(urls, r.URL.String())
		s := statuses[len(bodies)-1]
		return &http.Response{StatusCode: s}, nil
	}
	o := retryOptions{
		Retries:           3,
		Interval:          time.Millisecond,
		Sleep:             func(time.Duration) {},
		ShouldRetryStatus: retryCodes,
		Counter:           counter,
		UpdateRequest: func(r *http.Request) {
			r.URL.Path = "/next"
		},
	}

	req, err := http.NewRequest(http.MethodPost, "http://example.com/first", io.NopCloser(strings.NewReader("payload")))
	require.NoError(t, err)

	resp, err := retryTransactor(o, next)(req)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, []string{"payload", "payload", "payload"}, bodies)
	assert.Equal(t, []string{"http://example.com/first", "http://example.com/next", "http://example.com/next"}, urls)
	assert.Equal(t, 2.0, counter.n)
}
