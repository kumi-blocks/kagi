package object

import "testing"

func TestPrivateKeyJwtCredentialReplacesOnlyTheClientsOwn(t *testing.T) {
	workload := &FederatedCredential{Issuer: "https://token.actions.githubusercontent.com", Subject: "repo:acme/*"}
	application := &Application{ClientId: "acme.console", FederatedCredentials: []*FederatedCredential{
		workload, {Issuer: "acme.console", Subject: "acme.console", JwksUri: "https://old.example/jwks"}, nil,
	}}

	SetPrivateKeyJwtCredential(application, "https://console.example/jwks")

	if len(application.FederatedCredentials) != 2 || application.FederatedCredentials[0] != workload {
		t.Fatalf("credentials = %+v", application.FederatedCredentials)
	}
	if application.TokenEndpointAuthMethod != PrivateKeyJwtAuthMethod {
		t.Fatalf("auth method = %q", application.TokenEndpointAuthMethod)
	}
	if got := GetPrivateKeyJwtJwksUri(application); got != "https://console.example/jwks" {
		t.Fatalf("jwks uri = %q", got)
	}
}

func TestPrivateKeyJwtJwksUriIsEmptyForAnotherAuthMethod(t *testing.T) {
	application := &Application{ClientId: "acme.console", TokenEndpointAuthMethod: "client_secret_post", FederatedCredentials: []*FederatedCredential{
		{Issuer: "acme.console", Subject: "acme.console", JwksUri: "https://console.example/jwks"},
	}}
	if got := GetPrivateKeyJwtJwksUri(application); got != "" {
		t.Fatalf("jwks uri = %q", got)
	}

	SetPrivateKeyJwtCredential(application, "")
	if len(application.FederatedCredentials) != 0 || getPrivateKeyJwtCredential(application) != nil {
		t.Fatalf("an empty jwks uri takes the credential away: %+v", application.FederatedCredentials)
	}
}
