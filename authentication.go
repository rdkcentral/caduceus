// SPDX-FileCopyrightText: 2021 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/rdkcentral/bascule"
	"github.com/rdkcentral/bascule/basculehttp"
	"github.com/rdkcentral/bascule/basculehttp/basculecaps"
	"github.com/rdkcentral/touchstone"
	"github.com/spf13/cast"
	"go.uber.org/zap"
)

const (
	reasonMissingValues       = "auth_is_missing_values"
	reasonUndeterminedID      = "undetermined_partner_ID"
	reasonEmptyCapabilities   = "empty_capabilities_list"
	reasonNoCapabilitiesMatch = "no_capabilities_match"
	reasonUnknown             = "unknown"

	wildcardPartner = "wildcard"
	manyPartners    = "many"
	nonePartner     = "none"
	wildcard        = "*"

	endpointNotRecognized = "not_recognized"

	outcomeAccepted        = "Accepted"
	outcomeMissingHeader   = "missing_header"
	outcomeInvalidHeader   = "invalid_header"
	outcomeKeyNotSupported = "key_not_supported"
	outcomeParseFailed     = "parse_failed"
	outcomeChecksFailed    = "checks_failed"
)

var (
	partnerKeys = []string{"allowedResources", "allowedPartners"}

	errNoAttributes      = errors.New("token has no attributes")
	errGettingPartnerIDs = errors.New("couldn't get partner IDs from attributes")
	errEmptyPrincipal    = errors.New("empty principal")
	errBasicCredentials  = errors.New("unknown user or wrong password")
)

// checksFailedError marks an error from the authorization step, so that it is
// answered as a failed check rather than as a failed authentication.
type checksFailedError struct {
	err error
}

func (e checksFailedError) Error() string { return e.err.Error() }
func (e checksFailedError) Unwrap() error { return e.err }

type authMetrics struct {
	validation *prometheus.CounterVec
	capability *prometheus.CounterVec
}

func newAuthMetrics(tf *touchstone.Factory) (authMetrics, error) {
	if tf == nil {
		return authMetrics{}, errors.New("nil touchstone factory")
	}

	validation, err := tf.NewCounterVec(prometheus.CounterOpts{
		Name: "auth_validation",
		Help: "Counter for success and failure reason results through bascule",
	}, "outcome")
	if err != nil {
		return authMetrics{}, fmt.Errorf("create auth validation counter: %w", err)
	}

	capability, err := tf.NewCounterVec(prometheus.CounterOpts{
		Name: "auth_capability_check",
		Help: "Counter for the capability checker, providing outcome information by client, partner, and endpoint",
	}, "outcome", "reason", "clientid", "partnerid", "endpoint")
	if err != nil {
		return authMetrics{}, fmt.Errorf("create auth capability counter: %w", err)
	}

	for _, opts := range []prometheus.HistogramOpts{
		{
			Name:    "auth_from_nbf_seconds",
			Help:    "Difference (in seconds) between time of JWT validation and nbf (including leeway)",
			Buckets: []float64{-61, -11, -2, -1, 0, 9, 60},
		},
		{
			Name:    "auth_from_exp_seconds",
			Help:    "Difference (in seconds) between time of JWT validation and exp (including leeway)",
			Buckets: []float64{-61, -11, -2, -1, 0, 9, 60},
		},
	} {
		if _, err := tf.NewHistogram(opts); err != nil {
			return authMetrics{}, fmt.Errorf("create %s histogram: %w", opts.Name, err)
		}
	}

	return authMetrics{validation: validation, capability: capability}, nil
}

// invalidAuthorizationHeader reports whether the header is present but too
// malformed to name an authorization scheme.
func invalidAuthorizationHeader(header string) bool {
	return header != "" && strings.Index(header, " ") < 1
}

// authFailureOutcome is the auth_validation outcome of a request that could
// not be authenticated.
func authFailureOutcome(request *http.Request, err error) string {
	var unsupported *basculehttp.UnsupportedSchemeError
	switch {
	case errors.Is(err, bascule.ErrMissingCredentials):
		return outcomeMissingHeader
	case invalidAuthorizationHeader(request.Header.Get(basculehttp.DefaultAuthorizationHeader)):
		return outcomeInvalidHeader
	case errors.As(err, &unsupported):
		return outcomeKeyNotSupported
	default:
		return outcomeParseFailed
	}
}

// authErrorStatusCoder gives the status code of a rejected request.  A failed
// check is 403 in every API version.  Any other failure is 401 and, in the
// previous API version, 403, or 400 for a header that can't be read.
func authErrorStatusCoder(legacy bool) basculehttp.ErrorStatusCoder {
	return func(request *http.Request, err error) int {
		var failed checksFailedError
		switch {
		case errors.As(err, &failed):
			return http.StatusForbidden
		case !legacy:
			return http.StatusUnauthorized
		case invalidAuthorizationHeader(request.Header.Get(basculehttp.DefaultAuthorizationHeader)):
			return http.StatusBadRequest
		default:
			return http.StatusForbidden
		}
	}
}

// emptyErrorMarshaler keeps the reason a request failed out of the response.
func emptyErrorMarshaler(*http.Request, error) (string, []byte, error) {
	return "text/plain; charset=utf-8", nil, nil
}

// authMetricListener counts the outcome of each request's authentication and
// authorization, and logs the failures.
type authMetricListener struct {
	counter *prometheus.CounterVec
}

func (listener authMetricListener) OnAuthenticate(event bascule.AuthenticateEvent[*http.Request]) {
	if event.Err == nil {
		return
	}

	outcome := authFailureOutcome(event.Source, event.Err)
	listener.counter.WithLabelValues(outcome).Inc()
	getLogger(event.Source.Context()).Error("authentication failed", zap.String("reason", outcome), zap.Error(event.Err))
}

func (listener authMetricListener) OnAuthorize(event bascule.AuthorizeEvent[*http.Request]) {
	if event.Err != nil {
		listener.counter.WithLabelValues(outcomeChecksFailed).Inc()
		getLogger(event.Resource.Context()).Error("authorization failed", zap.Error(event.Err))
		return
	}

	listener.counter.WithLabelValues(outcomeAccepted).Inc()
}

// basicCredentialsValidator rejects a Basic token that isn't one of the
// allowed user and password pairs.
func basicCredentialsValidator(allowed map[string]string) func(context.Context, *http.Request, bascule.Token) error {
	return func(_ context.Context, _ *http.Request, token bascule.Token) error {
		basic, ok := token.(basculehttp.BasicToken)
		if !ok {
			return nil
		}

		expected, known := allowed[basic.UserName()]

		// compare even for an unknown user so that both failures take the same time
		match := subtle.ConstantTimeCompare([]byte(basic.Password()), []byte(expected)) == 1
		if !known || !match {
			return fmt.Errorf("%w: %w", bascule.ErrBadCredentials, errBasicCredentials)
		}

		return nil
	}
}

// bearerRules are the rules only bearer tokens are held to: a non-empty
// principal and then, when it's configured, the capability check.  Basic
// tokens are always approved.
type bearerRules struct {
	capabilities *capabilityMetricValidator
}

func (rules bearerRules) Approve(ctx context.Context, request *http.Request, token bascule.Token) error {
	if _, basic := token.(basculehttp.BasicToken); basic {
		return nil
	}

	if token.Principal() == "" {
		return checksFailedError{err: errEmptyPrincipal}
	}

	if rules.capabilities != nil {
		return rules.capabilities.Approve(ctx, request, token)
	}

	return nil
}

// capabilityMetricValidator checks that a token has a capability for the
// request, and counts the result.  Unless it enforces, a failed check doesn't
// reject the request.
type capabilityMetricValidator struct {
	approver  *basculecaps.Approver
	normalize func(url.URL) url.URL
	counter   *prometheus.CounterVec
	endpoints []*regexp.Regexp
	enforce   bool
}

// newCapabilityValidator builds the capability check for one API version.
// pathPrefix is removed from the request path before it is checked, so that
// capabilities don't depend on the API version.
func newCapabilityValidator(cfg CapabilityConfig, pathPrefix string, counter *prometheus.CounterVec, endpoints []*regexp.Regexp) (*capabilityMetricValidator, error) {
	normalize := func(u url.URL) url.URL {
		u.Path = strings.TrimPrefix(u.Path, pathPrefix)
		u.RawPath = strings.TrimPrefix(u.RawPath, pathPrefix)
		return u
	}

	options := []basculecaps.ApproverOption{
		basculecaps.WithPrefixRegexes(cfg.Prefix),
		basculecaps.WithURLNormalizeFunc(normalize),
	}
	if cfg.AcceptAllMethod != "" {
		options = append(options, basculecaps.WithAllMethod(cfg.AcceptAllMethod))
	}

	approver, err := basculecaps.NewApprover(options...)
	if err != nil {
		return nil, err
	}

	return &capabilityMetricValidator{
		approver:  approver,
		normalize: normalize,
		counter:   counter,
		endpoints: endpoints,
		enforce:   cfg.Type == "enforce",
	}, nil
}

func (validator *capabilityMetricValidator) Approve(ctx context.Context, request *http.Request, token bascule.Token) error {
	client, partner, endpoint, reason, err := validator.check(ctx, request, token)
	outcome := "accepted"
	if err != nil && validator.enforce {
		outcome = "rejected"
	}
	validator.counter.WithLabelValues(outcome, reason, client, partner, endpoint).Inc()
	if err != nil && validator.enforce {
		return checksFailedError{err: err}
	}
	return nil
}

func (validator *capabilityMetricValidator) check(ctx context.Context, request *http.Request, token bascule.Token) (client, partner, endpoint, reason string, err error) {
	client = token.Principal()
	attributes, ok := token.(bascule.AttributesAccessor)
	if !ok {
		return client, "", "", reasonMissingValues, errNoAttributes
	}
	value, ok := bascule.GetAttribute[any](attributes, partnerKeys...)
	if !ok {
		return client, "", "", reasonUndeterminedID, errGettingPartnerIDs
	}
	partners, err := cast.ToStringSliceE(value)
	if err != nil {
		return client, "", "", reasonUndeterminedID, err
	}
	partner = determinePartnerMetric(partners)

	normalized := validator.normalize(*request.URL)
	path := normalized.EscapedPath()
	endpoint = endpointNotRecognized
	for _, pattern := range validator.endpoints {
		match := pattern.FindStringIndex(path)
		if len(match) > 0 && match[0] == 0 {
			endpoint = pattern.String()
			break
		}
	}

	err = validator.approver.Approve(ctx, request, token)
	switch {
	case err == nil:
	case errors.Is(err, basculecaps.ErrNoCapabilities):
		reason = reasonEmptyCapabilities
	case errors.Is(err, basculecaps.ErrNoMatchingCapability):
		reason = reasonNoCapabilitiesMatch
	default:
		reason = reasonUnknown
	}
	return
}

// determinePartnerMetric chooses the partner label of the capability check
// metric.
func determinePartnerMetric(partners []string) string {
	switch len(partners) {
	case 0:
		return nonePartner
	case 1:
		if partners[0] == wildcard {
			return wildcardPartner
		}
		return partners[0]
	}

	for _, partner := range partners {
		if partner == wildcard {
			return wildcardPartner
		}
	}

	return manyPartners
}
