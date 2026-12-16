// SPDX-FileCopyrightText: 2025 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/sethvargo/go-retry"
	"go.uber.org/zap"
)

const (
	defaultRetryInterval = time.Second
	maxDrainBytes        = 4096
)

var errRetryStatus = errors.New("retryable response status")

// retryDoer wraps next so that a failed transaction is retried up to retries
// times, waiting interval between attempts.  A transaction fails on a
// temporary error or a retryable status code.  onRetry runs before each
// retry, e.g. to change the request's URL.  The request body is replayed
// through GetBody.
func retryDoer(logger *zap.Logger, retries int, interval time.Duration, onRetry func(*http.Request), next func(*http.Request) (*http.Response, error)) func(*http.Request) (*http.Response, error) {
	var maxRetries uint64
	if retries > 0 {
		maxRetries = uint64(retries)
	}
	if maxRetries == 0 {
		return next
	}
	if interval < 1 {
		interval = defaultRetryInterval
	}

	return func(request *http.Request) (*http.Response, error) {
		var (
			response *http.Response
			attempt  int
		)

		err := retry.Do(request.Context(), retry.WithMaxRetries(maxRetries, retry.NewConstant(interval)), func(context.Context) error {
			if attempt > 0 {
				if request.GetBody != nil {
					body, err := request.GetBody()
					if err != nil {
						return err
					}
					request.Body = body
				}
				previousHost := request.URL.Host
				onRetry(request)
				if request.Host == previousHost {
					request.Host = request.URL.Host
				}
				logger.Debug("retrying HTTP transaction", zap.String("url", request.URL.String()), zap.Int("retry", attempt))
			}
			attempt++

			var err error
			// Ownership moves to the retry loop: it closes retry responses or returns the final response.
			//nolint:bodyclose
			response, err = next(request)
			switch {
			case err != nil:
				retryable := shouldRetry(err)
				if retryable && attempt <= retries {
					drainAndCloseResponse(response)
					response = nil
					return retry.RetryableError(err)
				}
				closeResponseBody(response)
				if retryable {
					return retry.RetryableError(err)
				}
				return err
			case retryCodes(response.StatusCode):
				if attempt <= retries {
					drainAndCloseResponse(response)
				}
				return retry.RetryableError(fmt.Errorf("%w: %d", errRetryStatus, response.StatusCode))
			}
			return nil
		})

		// running out of retries on a status code is not an error, the
		// last response is returned for the caller to examine
		if errors.Is(err, errRetryStatus) {
			err = nil
		}
		if err != nil {
			logger.Error("All HTTP transaction retries failed", zap.String("url", request.URL.String()), zap.Error(err), zap.Int("retries", retries))
		}

		return response, err
	}
}

// drainAndCloseResponse reads a bounded amount of the body so the connection
// can be reused.  A body left open is cut off by the client timeout, and a
// larger one is closed without being read to the end.
func drainAndCloseResponse(response *http.Response) {
	if response == nil || response.Body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxDrainBytes))
	_ = response.Body.Close()
}

// closeResponseBody closes the body without reading it.
func closeResponseBody(response *http.Response) {
	if response != nil && response.Body != nil {
		_ = response.Body.Close()
	}
}

// shouldRetry reports whether an error is temporary.
func shouldRetry(err error) bool {
	var te interface{ Temporary() bool }
	return errors.As(err, &te) && te.Temporary()
}

// retryCodes reports the response statuses that are retried.
func retryCodes(status int) bool {
	switch status {
	case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusGatewayTimeout:
		return true
	}
	return false
}
