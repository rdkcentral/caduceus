// SPDX-FileCopyrightText: 2021 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/go-kit/kit/metrics"
	"github.com/rdkcentral/bascule"
	"github.com/rdkcentral/bascule/basculehttp"
	"github.com/rdkcentral/webpa-common/v2/xmetrics"
	"github.com/spf13/cast"
	"go.uber.org/zap"
)

const (
	reasonMissingValues            = "auth_is_missing_values"
	reasonUndeterminedID           = "undetermined_partner_ID"
	reasonUndeterminedCapabilities = "undetermined_capabilities"
	reasonEmptyCapabilities        = "empty_capabilities_list"
	reasonNoCapabilitiesMatch      = "no_capabilities_match"
	reasonUnknown                  = "unknown"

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
	capabilityKeys = []string{"capabilities"}
	partnerKeys    = []string{"allowedResources", "allowedPartners"}

	errNoAttributes         = reasonError{err: errors.New("token has no attributes"), reason: reasonMissingValues}
	errNoCapabilities       = reasonError{err: errors.New("expected at least one capability"), reason: reasonEmptyCapabilities}
	errNoCapabilityMatch    = reasonError{err: errors.New("no valid capability for endpoint"), reason: reasonNoCapabilitiesMatch}
	errGettingCapabilities  = reasonError{err: errors.New("couldn't get capabilities from attributes"), reason: reasonUndeterminedCapabilities}
	errCapabilitiesNotSlice = reasonError{err: errors.New("expected a string slice"), reason: reasonUndeterminedCapabilities}
	errGettingPartnerIDs    = errors.New("couldn't get partner IDs from attributes")
	errEmptyPrincipal       = errors.New("empty principal")
	errBasicCredentials     = errors.New("unknown user or wrong password")
)

// reasonError is an error that also says why it happened, for the reason label
// of the capability check metric.
type reasonError struct {
	err    error
	reason string
}

func (e reasonError) Error() string  { return e.err.Error() }
func (e reasonError) Unwrap() error  { return e.err }
func (e reasonError) Reason() string { return e.reason }

// checksFailedError marks an error from the authorization step, so that it is
// answered as a failed check rather than as a failed authentication.
type checksFailedError struct {
	err error
}

func (e checksFailedError) Error() string { return e.err.Error() }
func (e checksFailedError) Unwrap() error { return e.err }

func authCapabilitiesMetrics() []xmetrics.Metric {
	return []xmetrics.Metric{{
		Name:       "auth_capability_check",
		Type:       xmetrics.CounterType,
		Help:       "Counter for the capability checker, providing outcome information by client, partner, and endpoint",
		LabelNames: []string{"outcome", "reason", "clientid", "partnerid", "endpoint"},
	}}
}

func authValidationMetrics() []xmetrics.Metric {
	return []xmetrics.Metric{
		{
			Name:       "auth_validation",
			Type:       xmetrics.CounterType,
			Help:       "Counter for success and failure reason results through bascule",
			LabelNames: []string{"outcome"},
		},
		{
			Name:    "auth_from_nbf_seconds",
			Type:    xmetrics.HistogramType,
			Help:    "Difference (in seconds) between time of JWT validation and nbf (including leeway)",
			Buckets: []float64{-61, -11, -2, -1, 0, 9, 60},
		},
		{
			Name:    "auth_from_exp_seconds",
			Type:    xmetrics.HistogramType,
			Help:    "Difference (in seconds) between time of JWT validation and exp (including leeway)",
			Buckets: []float64{-61, -11, -2, -1, 0, 9, 60},
		},
	}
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
	counter metrics.Counter
}

func (listener authMetricListener) OnAuthenticate(event bascule.AuthenticateEvent[*http.Request]) {
	if event.Err == nil {
		return
	}

	outcome := authFailureOutcome(event.Source, event.Err)
	listener.counter.With("outcome", outcome).Add(1)
	getLogger(event.Source.Context()).Error("authentication failed", zap.String("reason", outcome), zap.Error(event.Err))
}

func (listener authMetricListener) OnAuthorize(event bascule.AuthorizeEvent[*http.Request]) {
	if event.Err != nil {
		listener.counter.With("outcome", outcomeChecksFailed).Add(1)
		getLogger(event.Resource.Context()).Error("authorization failed", zap.Error(event.Err))
		return
	}

	listener.counter.With("outcome", outcomeAccepted).Add(1)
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

type capabilityEndpointCheck struct {
	prefix    *regexp.Regexp
	allMethod string
}

func (check capabilityEndpointCheck) Name() string { return "regex" }

func (check capabilityEndpointCheck) Authorized(capability, path, method string) bool {
	parts := check.prefix.FindStringSubmatch(capability)
	if len(parts) < 3 || (parts[2] != check.allMethod && parts[2] != strings.ToLower(method)) {
		return false
	}
	pattern, err := regexp.Compile(parts[1])
	if err != nil {
		return false
	}
	match := pattern.FindStringIndex(path)
	return len(match) > 0 && match[0] == 0
}

// capabilityMetricValidator checks that a token has a capability for the
// request, and counts the result.  Unless it enforces, a failed check doesn't
// reject the request.
type capabilityMetricValidator struct {
	checker   capabilityEndpointCheck
	counter   metrics.Counter
	endpoints []*regexp.Regexp
	enforce   bool

	// pathPrefix is removed from the request path before it is checked, so
	// that capabilities don't depend on the API version.
	pathPrefix string
}

func (validator capabilityMetricValidator) withPathPrefix(prefix string) *capabilityMetricValidator {
	validator.pathPrefix = prefix
	return &validator
}

func (validator *capabilityMetricValidator) Approve(_ context.Context, request *http.Request, token bascule.Token) error {
	client, partner, endpoint, reason, err := validator.check(request, token)
	outcome := "accepted"
	if err != nil && validator.enforce {
		outcome = "rejected"
	}
	validator.counter.With("outcome", outcome, "reason", reason, "clientid", client, "partnerid", partner, "endpoint", endpoint).Add(1)
	if err != nil && validator.enforce {
		return checksFailedError{err: err}
	}
	return nil
}

func (validator *capabilityMetricValidator) check(request *http.Request, token bascule.Token) (client, partner, endpoint, reason string, err error) {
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

	path := strings.TrimPrefix(request.URL.EscapedPath(), validator.pathPrefix)
	endpoint = endpointNotRecognized
	for _, pattern := range validator.endpoints {
		match := pattern.FindStringIndex(path)
		if len(match) > 0 && match[0] == 0 {
			endpoint = pattern.String()
			break
		}
	}

	err = validator.checkCapabilities(attributes, path, request.Method)
	if err != nil {
		reason = reasonUnknown
		var reasoner interface{ Reason() string }
		if errors.As(err, &reasoner) {
			reason = reasoner.Reason()
		}
	}
	return
}

func (validator *capabilityMetricValidator) checkCapabilities(attributes bascule.AttributesAccessor, path, method string) error {
	value, ok := bascule.GetAttribute[any](attributes, capabilityKeys...)
	if !ok {
		return fmt.Errorf("%w using key path %v", errGettingCapabilities, capabilityKeys)
	}

	capabilities, err := cast.ToStringSliceE(value)
	if err != nil {
		return fmt.Errorf("%w for capabilities \"%v\": %w", errCapabilitiesNotSlice, value, err)
	}

	if len(capabilities) == 0 {
		return errNoCapabilities
	}

	for _, capability := range capabilities {
		if validator.checker.Authorized(capability, path, method) {
			return nil
		}
	}

	return fmt.Errorf("%w in [%v] with %v endpoint checker", errNoCapabilityMatch, capabilities, validator.checker.Name())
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
