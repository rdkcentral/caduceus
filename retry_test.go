// SPDX-FileCopyrightText: 2025 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"io"
	"net/http"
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
			doer := retryDoer(zap.NewNop(), tc.retries, time.Millisecond, func(r *http.Request) {
				retries++
				r.URL.Path = "/next"
			}, next)

			req, err := http.NewRequest(http.MethodPost, "http://example.com/first", bytes.NewReader([]byte("payload")))
			require.NoError(t, err)

			resp, err := doer(req)
			require.NoError(t, err)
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
