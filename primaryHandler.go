// SPDX-FileCopyrightText: 2023 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"syscall"

	"github.com/gorilla/mux"
	"github.com/justinas/alice"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/rdkcentral/bascule"
	"github.com/rdkcentral/bascule/basculehttp"
	"github.com/rdkcentral/bascule/basculejwt"
	"github.com/rdkcentral/touchstone"
	"github.com/spf13/viper"
	"go.uber.org/zap"

	// nolint:staticcheck
	"github.com/rdkcentral/webpa-common/v2/xmetrics"
)

const (
	apiVersion         = "v4"
	prevAPIVersion     = "v3"
	apiBase            = "api/" + apiVersion
	apiBaseDualVersion = "api/{version:" + apiVersion + "|" + prevAPIVersion + "}"
)

type CapabilityConfig struct {
	Type            string
	Prefix          string
	AcceptAllMethod string
	EndpointBuckets []string
}

// JWTValidator provides a convenient way to define jwt validator through config files
type JWTValidator struct {
	// Config is used to create the key providers for JWT verification keys
	Config KeyConfig `json:"config"`

	// Leeway is used to set the amount of time buffer should be given to JWT
	// time values, such as nbf
	Leeway Leeway
}

func NewPrimaryHandler(l *zap.Logger, v *viper.Viper, registry xmetrics.Registry, tf *touchstone.Factory, sw *ServerHandler, router *mux.Router, prevVersionSupport bool) (*mux.Router, error) {
	auth, err := authenticationMiddleware(v, l, registry, tf)
	if err != nil {
		// nolint:errorlint
		return nil, fmt.Errorf("unable to build authentication middleware: %v", err)
	}

	// if we want to support the previous API version, then include it in the
	// api base.
	urlPrefix := fmt.Sprintf("/%s", apiBase)
	if prevVersionSupport {
		urlPrefix = fmt.Sprintf("/%s", apiBaseDualVersion)
	}

	router.Handle(urlPrefix+"/notify", auth.Then(sw)).Methods("POST")

	return router, nil
}

// authenticationMiddleware configures the authorization requirements for requests to reach the main handler
func authenticationMiddleware(v *viper.Viper, logger *zap.Logger, registry xmetrics.Registry, tf *touchstone.Factory) (*alice.Chain, error) {
	if registry == nil {
		return nil, errors.New("nil registry")
	}

	listener := authMetricListener{counter: registry.NewCounter("auth_validation")}

	basicAllowed := make(map[string]string)
	basicAuth := v.GetStringSlice("authHeader")
	for _, a := range basicAuth {
		decoded, err := base64.StdEncoding.DecodeString(a)
		if err != nil {
			logger.Info("failed to decode auth header", zap.String("authHeader", a), zap.Error(err))
			continue
		}

		i := bytes.IndexByte(decoded, ':')
		logger.Debug("decoded string", zap.ByteString("string", decoded), zap.Int("i", i))
		if i > 0 {
			basicAllowed[string(decoded[:i])] = string(decoded[i+1:])
		}
	}
	logger.Debug("Created list of allowed basic auths", zap.Any("allowed", basicAllowed), zap.Any("config", basicAuth))

	var jwtVal JWTValidator
	// Get jwt configuration, including the configuration of the key providers
	v.UnmarshalKey("jwtValidator", &jwtVal)

	keys, err := newKeyProvider(jwtVal.Config, logger, tf)
	if err != nil {
		return &alice.Chain{}, fmt.Errorf("failed to create key provider: %w", err)
	}

	if keys.KeySet != nil {
		// context.Background() is for the unused `context.Context` argument in Start
		if err := keys.KeySet.Start(context.Background()); err != nil {
			return &alice.Chain{}, fmt.Errorf("failed to start key refresh: %w", err)
		}

		// Shutdown the refresh goroutines when SIGTERM
		sigs := make(chan os.Signal, 1)
		signal.Notify(sigs, syscall.SIGTERM)
		go func() {
			<-sigs
			// context.Background() is for the unused `context.Context` argument in Stop
			keys.KeySet.Stop(context.Background())
		}()
	}

	parserOptions := []basculehttp.AuthorizationParserOption{}
	validators := []bascule.Validator[*http.Request]{}
	if len(basicAllowed) > 0 {
		parserOptions = append(parserOptions, basculehttp.WithBasic())
		validators = append(validators, basculehttp.AsValidator(basicCredentialsValidator(basicAllowed)))
	}

	if keys.Provider != nil {
		parseOptions := append([]jwt.ParseOption{
			jwt.WithKeyProvider(keys.Provider),
			// a token without a subject can't be authenticated, but one with an
			// empty subject is rejected later, by the checks
			jwt.WithRequiredClaim("sub"),
		}, validateOptions(jwtVal.Leeway)...)
		parser, err := basculejwt.NewTokenParser(parseOptions...)
		if err != nil {
			return &alice.Chain{}, fmt.Errorf("failed to create jwt parser: %w", err)
		}

		parserOptions = append(parserOptions, basculehttp.WithScheme(basculehttp.SchemeBearer, parser))
	}

	authorizationParser, err := basculehttp.NewAuthorizationParser(parserOptions...)
	if err != nil {
		return &alice.Chain{}, fmt.Errorf("failed to create authorization parser: %w", err)
	}

	authenticator, err := basculehttp.NewAuthenticator(
		bascule.WithTokenParsers[*http.Request](authorizationParser),
		bascule.WithValidators(validators...),
		bascule.WithAuthenticateListeners(bascule.Listener[bascule.AuthenticateEvent[*http.Request]](
			bascule.ListenerFunc[bascule.AuthenticateEvent[*http.Request]](listener.OnAuthenticate))),
	)
	if err != nil {
		return &alice.Chain{}, fmt.Errorf("failed to create authenticator: %w", err)
	}

	// only add capability check if the configuration is set
	var capabilities *capabilityMetricValidator
	var capabilityCheck CapabilityConfig
	v.UnmarshalKey("capabilityCheck", &capabilityCheck)
	if capabilityCheck.Type == "enforce" || capabilityCheck.Type == "monitor" {
		var endpoints []*regexp.Regexp
		prefix, err := regexp.Compile("^" + capabilityCheck.Prefix + "(.+):(.+?)$")
		if err != nil {

			// nolint:errorlint
			return nil, fmt.Errorf("failed to create capability check: %v", err)
		}
		for _, e := range capabilityCheck.EndpointBuckets {
			r, err := regexp.Compile(e)
			if err != nil {
				logger.Error("failed to compile regular expression", zap.Any("regex", e), zap.Error(err))
				continue
			}
			endpoints = append(endpoints, r)
		}
		capabilities = &capabilityMetricValidator{
			checker: capabilityEndpointCheck{
				prefix: prefix, allMethod: capabilityCheck.AcceptAllMethod,
			},
			counter:   registry.NewCounter("auth_capability_check"),
			endpoints: endpoints,
			enforce:   capabilityCheck.Type == "enforce",
		}
	}

	// the two API versions differ in the paths capabilities are checked against
	// and in how a rejected request is answered
	newChain := func(path string, legacy bool) (alice.Chain, error) {
		rules := bearerRules{}
		if capabilities != nil {
			rules.capabilities = capabilities.withPathPrefix(path)
		}

		authorizer, err := basculehttp.NewAuthorizer(
			bascule.WithApprovers[*http.Request](rules),
			bascule.WithAuthorizeListeners(bascule.Listener[bascule.AuthorizeEvent[*http.Request]](
				bascule.ListenerFunc[bascule.AuthorizeEvent[*http.Request]](listener.OnAuthorize))),
		)
		if err != nil {
			return alice.Chain{}, err
		}

		options := []basculehttp.MiddlewareOption{
			basculehttp.WithAuthenticator(authenticator),
			basculehttp.WithAuthorizer(authorizer),
			basculehttp.WithErrorStatusCoder(authErrorStatusCoder(legacy)),
			basculehttp.WithErrorMarshaler(emptyErrorMarshaler),
		}
		if !legacy {
			options = append(options, basculehttp.WithChallenges(basculehttp.Challenge{Scheme: basculehttp.SchemeBearer}))
		}

		middleware, err := basculehttp.NewMiddleware(options...)
		if err != nil {
			return alice.Chain{}, err
		}

		return alice.New(setLogger(logger), middleware.Then), nil
	}

	authChain, err := newChain("/"+apiBase+"/", false)
	if err != nil {
		return &alice.Chain{}, fmt.Errorf("failed to create authentication chain: %w", err)
	}

	authChainLegacy, err := newChain("/api/"+prevAPIVersion+"/", true)
	if err != nil {
		return &alice.Chain{}, fmt.Errorf("failed to create legacy authentication chain: %w", err)
	}

	versionCompatibleAuth := alice.New(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(r http.ResponseWriter, req *http.Request) {
			vars := mux.Vars(req)
			if vars != nil {
				if vars["version"] == prevAPIVersion {
					authChainLegacy.Then(next).ServeHTTP(r, req)
					return
				}
			}
			authChain.Then(next).ServeHTTP(r, req)
		})
	})
	return &versionCompatibleAuth, nil
}

// validateOptions are the jwt options that check the time claims of a token
// with the leeway.
func validateOptions(leeway Leeway) []jwt.ParseOption {
	validators := leeway.validators()
	options := make([]jwt.ParseOption, 0, len(validators))
	for _, v := range validators {
		options = append(options, v)
	}

	return options
}
