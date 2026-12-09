// SPDX-FileCopyrightText: 2025 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"go.uber.org/zap"
)

const defaultRetryInterval = time.Second

// retryOptions configures retryTransactor.
type retryOptions struct {
	Logger   *zap.Logger
	Retries  int
	Interval time.Duration
	// Sleep defaults to time.Sleep.
	Sleep func(time.Duration)
	// ShouldRetry decides whether a transport error is retried.
	ShouldRetry func(error) bool
	// ShouldRetryStatus decides whether a response status code is retried.
	ShouldRetryStatus func(int) bool
	// Counter is incremented once per retry.
	Counter interface{ Add(float64) }
	// UpdateRequest is invoked before each retry, e.g. to change the URL.
	UpdateRequest func(*http.Request)
}

// retryTransactor wraps next so that failed transactions are retried
// up to o.Retries times.
func retryTransactor(o retryOptions, next func(*http.Request) (*http.Response, error)) func(*http.Request) (*http.Response, error) {
	if o.Retries < 1 {
		return next
	}
	if o.Logger == nil {
		o.Logger = zap.NewNop()
	}
	if o.ShouldRetry == nil {
		o.ShouldRetry = func(error) bool { return false }
	}
	if o.ShouldRetryStatus == nil {
		o.ShouldRetryStatus = func(int) bool { return false }
	}
	if o.UpdateRequest == nil {
		o.UpdateRequest = func(*http.Request) {}
	}
	if o.Interval < 1 {
		o.Interval = defaultRetryInterval
	}
	if o.Sleep == nil {
		o.Sleep = time.Sleep
	}

	return func(request *http.Request) (*http.Response, error) {
		if err := ensureRewindable(request); err != nil {
			return nil, err
		}

		var statusCode int
		response, err := next(request)
		if response != nil {
			statusCode = response.StatusCode
		}

		for r := 0; r < o.Retries && ((err != nil && o.ShouldRetry(err)) || o.ShouldRetryStatus(statusCode)); r++ {
			if o.Counter != nil {
				o.Counter.Add(1.0)
			}
			o.Sleep(o.Interval)
			o.Logger.Debug("retrying HTTP transaction", zap.String("url", request.URL.String()), zap.Error(err), zap.Int("retry", r+1), zap.Int("statusCode", statusCode))

			if err := rewind(request); err != nil {
				return nil, err
			}

			o.UpdateRequest(request)
			response, err = next(request)
			statusCode = 0
			if response != nil {
				statusCode = response.StatusCode
			}
		}

		if err != nil {
			o.Logger.Error("All HTTP transaction retries failed", zap.String("url", request.URL.String()), zap.Error(err), zap.Int("retries", o.Retries))
		}

		return response, err
	}
}

// ensureRewindable buffers the request body if it can't already be replayed.
func ensureRewindable(r *http.Request) error {
	if r.GetBody != nil || r.Body == nil {
		return nil
	}

	b, err := io.ReadAll(r.Body)
	r.Body.Close()
	if err != nil {
		return err
	}

	r.Body = io.NopCloser(bytes.NewReader(b))
	r.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(b)), nil
	}
	return nil
}

func rewind(r *http.Request) error {
	if r.GetBody != nil {
		b, err := r.GetBody()
		if err != nil {
			return err
		}
		r.Body = b
		return nil
	}
	if r.Body == nil {
		return nil
	}
	return errors.New("that request is not rewindable")
}

// shouldRetry retries temporary errors, except context deadline expirations.
func shouldRetry(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var te interface{ Temporary() bool }
	if errors.As(err, &te) {
		return te.Temporary()
	}
	return false
}

// retryCodes reports the response statuses that are retried.
func retryCodes(status int) bool {
	switch status {
	case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusGatewayTimeout:
		return true
	}
	return false
}
