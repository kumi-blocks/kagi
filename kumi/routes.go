package kumi

import (
	"net/http"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
)

// ListOpenRoutes answers the routes the identity provider serves, the OAuth and OIDC protocol, each with why it has no
// scope (ADR 42). The router serves no other one; a pattern without a method takes every method.
func ListOpenRoutes() map[string]auth.OpenRoute {
	const (
		client   = "The client proves itself in the request, as the protocol says."
		person   = "Answers the person of the token about themselves."
		metadata = "The public metadata and keys of the issuer."
	)
	return map[string]auth.OpenRoute{
		http.MethodPost + " /api/login/oauth/access_token":  {Class: auth.OpenPublic, Reason: client},
		http.MethodPost + " /api/login/oauth/refresh_token": {Class: auth.OpenPublic, Reason: client},
		http.MethodPost + " /api/login/oauth/introspect":    {Class: auth.OpenPublic, Reason: client},
		http.MethodPost + " /api/login/oauth/revoke":        {Class: auth.OpenPublic, Reason: client},

		http.MethodGet + " /api/userinfo":  {Class: auth.OpenToken, Reason: person},
		http.MethodPost + " /api/userinfo": {Class: auth.OpenToken, Reason: person},
		http.MethodGet + " /api/user":      {Class: auth.OpenToken, Reason: person},

		http.MethodGet + " /.well-known/openid-configuration":       {Class: auth.OpenPublic, Reason: metadata},
		http.MethodGet + " /.well-known/oauth-authorization-server": {Class: auth.OpenPublic, Reason: metadata},
		http.MethodGet + " /.well-known/access-token-jwks":          {Class: auth.OpenPublic, Reason: metadata},
		"/.well-known/jwks": {Class: auth.OpenPublic, Reason: metadata},
	}
}
