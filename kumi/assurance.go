package kumi

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
)

const (
	ResourcePrefix = "urn:kumi:"

	AuthMethodsClaim  = "amr"
	AuthTimeClaim     = "auth_time"
	AuthMethodPwd     = "pwd"
	AuthMethodFed     = "fed"
	AuthMethodOtp     = "otp"
	AuthMethodMfa     = "mfa"
	confirmationClaim = "cnf"

	// MFAPolicyClaim is the signed second factor policy of a person's tenant, as kumi-auth reads it (ADR 32).
	MFAPolicyClaim    = "kumi_mfa"
	MFAPolicyRequired = "required"
	MFAPolicyOptional = "optional"

	// SSOPolicyRequired is the organization whose people sign in only through its identity provider (ADR 34).
	SSOPolicyRequired = "required"
)

var (
	ErrInvalidTarget = errors.New("kumi: invalid resource")
	ErrUnboundMoney  = errors.New("kumi: a money scope needs a DPoP-bound token")
)

// DPoPAlgorithms are the only algorithms of a DPoP proof the fork takes, the same as kumi-auth (ADR 16 D3)
var DPoPAlgorithms = []string{"ES256"}

func IsDPoPAlgorithmAllowed(alg string) bool {
	return slices.Contains(DPoPAlgorithms, alg)
}

var moneyScopes atomic.Pointer[[]string]

// UseMoneyScopes adds the scopes the catalog marks as money to the ones of kumi-auth.
func UseMoneyScopes(scopes []string) {
	moneyScopes.Store(&scopes)
}

func IsMoneyScope(scope string) bool {
	if auth.IsMoneyPermission(auth.Permission(scope)) {
		return true
	}
	marked := moneyScopes.Load()
	return marked != nil && slices.Contains(*marked, scope)
}

// ReadResourceAudience answers the audience of an RFC 8707 resource, urn:kumi:<audience> for an audience of
// KUMI_SCOPE_AUDIENCES; an empty resource answers an empty audience
func ReadResourceAudience(resource string) (string, error) {
	if resource == "" {
		return "", nil
	}
	audience, found := strings.CutPrefix(resource, ResourcePrefix)
	if !found || audience == "" {
		return "", fmt.Errorf("%w: %q is not %s<audience>", ErrInvalidTarget, resource, ResourcePrefix)
	}
	prefixes, err := parseAudienceSpecs(readAudienceSpecs())
	if err != nil {
		return "", err
	}
	for _, known := range prefixes {
		if known == audience {
			return audience, nil
		}
	}
	return "", fmt.Errorf("%w: no product answers to %q", ErrInvalidTarget, resource)
}

// BuildAuthMethods answers the amr of a person's token (RFC 8176): fed or pwd for the first factor, and otp and mfa
// when the second factor was checked in this authentication. The slice is never nil, so a person's token always
// carries amr and only an app's token goes without it.
func BuildAuthMethods(federated bool, secondFactor bool) []string {
	res := []string{AuthMethodPwd}
	if federated {
		res = []string{AuthMethodFed}
	}
	if secondFactor {
		res = append(res, AuthMethodOtp, AuthMethodMfa)
	}
	return res
}

// ReadAuthMethods answers the amr of the claims, nil when the token has none (an app's token)
func ReadAuthMethods(claims map[string]any) []string {
	value, ok := claims[AuthMethodsClaim]
	if !ok || value == nil {
		return nil
	}
	return append([]string{}, splitScopes(readString(value))...)
}

// ReadAuthTime answers when the person of the claims authenticated, in Unix seconds, 0 when the token does not say
func ReadAuthTime(claims map[string]any) int64 {
	seconds, _ := readSeconds(claims[AuthTimeClaim])
	return seconds
}

// CheckIssuedToken checks the access token the fork is about to hand out, after its DPoP binding: a money scope
// needs cnf.jkt, and a token asked for a resource needs a scope of it
func CheckIssuedToken(claims map[string]any, resource string) error {
	if err := CheckTokenTarget(claims, resource); err != nil {
		return err
	}
	return CheckMoneyBinding(claims, readConfirmation(claims))
}

// CheckTokenTarget refuses a token asked for a resource it has no scope of (RFC 8707). It is decided when the
// authorization code is issued, before any token is written.
func CheckTokenTarget(claims map[string]any, resource string) error {
	if resource != "" && len(splitScopes(readString(claims["scope"]))) == 0 {
		return fmt.Errorf("%w: the client has no scope for %q", ErrInvalidTarget, resource)
	}
	return nil
}

// CheckMoneyBinding refuses a money scope in a token that is not bound to the DPoP key of thumbprint jkt (ADR 16 D3)
func CheckMoneyBinding(claims map[string]any, jkt string) error {
	if jkt != "" {
		return nil
	}
	for _, scope := range splitScopes(readString(claims["scope"])) {
		if IsMoneyScope(scope) {
			return fmt.Errorf("%w: the scope %s requires a DPoP proof (RFC 9449)", ErrUnboundMoney, scope)
		}
	}
	return nil
}

func readConfirmation(claims map[string]any) string {
	cnf, _ := claims[confirmationClaim].(map[string]any)
	jkt, _ := cnf["jkt"].(string)
	return jkt
}

// dropUnprovenMoneyScopes keeps the money scopes out of a person's token without MFA (ADR 16 D4), unless the tenant
// turned the second factor off and the token says kumi_mfa optional (ADR 32); an app's token has no amr and keeps
// them, bound to DPoP
func dropUnprovenMoneyScopes(claims map[string]any, scopes []string) []string {
	methods := ReadAuthMethods(claims)
	if methods == nil || slices.Contains(methods, AuthMethodMfa) || readString(claims[MFAPolicyClaim]) == MFAPolicyOptional {
		return scopes
	}
	res := []string{}
	for _, scope := range scopes {
		if !IsMoneyScope(scope) {
			res = append(res, scope)
		}
	}
	return res
}

// readResource answers the RFC 8707 resource the fork put in the aud: an absolute URI, where a client id has no colon
func readResource(claims map[string]any) (string, bool) {
	audiences := splitScopes(readString(claims["aud"]))
	if len(audiences) != 1 || audiences[0] == readString(claims["azp"]) || !strings.Contains(audiences[0], ":") {
		return "", false
	}
	return audiences[0], true
}

func keepAudienceScopes(scopes []string, audience string) ([]string, error) {
	prefixes, err := parseAudienceSpecs(readAudienceSpecs())
	if err != nil {
		return nil, err
	}
	res := []string{}
	for _, scope := range scopes {
		if prefixes[strings.SplitN(scope, ":", 2)[0]] == audience {
			res = append(res, scope)
		}
	}
	return res, nil
}
