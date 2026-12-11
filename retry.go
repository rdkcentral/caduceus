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

const defaultRetryInterval = time.Second

var errRetryStatus = errors.New("retryable response status")

// retryDoer wraps next so that a failed transaction is retried up to retries
// times, waiting interval between attempts.  A transaction fails on a
// temporary error or a retryable status code.  onRetry runs before each
// retry, e.g. to change the request's URL.  The request body is replayed
// through GetBody.
func retryDoer(logger *zap.Logger, retries int, interval time.Duration, onRetry func(*http.Request), next func(*http.Request) (*http.Response, error)) func(*http.Request) (*http.Response, error) {
	if retries < 1 {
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

		err := retry.Do(request.Context(), retry.WithMaxRetries(uint64(retries), retry.NewConstant(interval)), func(context.Context) error {
			if attempt > 0 {
				if response != nil && response.Body != nil {
					io.Copy(io.Discard, response.Body)
					response.Body.Close()
				}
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
			response, err = next(request)
			switch {
			case err != nil && shouldRetry(err):
				return retry.RetryableError(err)
			case err == nil && retryCodes(response.StatusCode):
				return retry.RetryableError(fmt.Errorf("%w: %d", errRetryStatus, response.StatusCode))
			}
			return err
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
