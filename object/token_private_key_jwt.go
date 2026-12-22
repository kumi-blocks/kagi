// Copyright 2026 The Casdoor Authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package object

// PrivateKeyJwtAuthMethod is the client authentication of RFC 7523 section 2.2: the client signs client_assertion with
// a key published at its jwks_uri.
const PrivateKeyJwtAuthMethod = "private_key_jwt"

// ClientSecretPostAuthMethod marks a client with published keys that still takes its secret.
const ClientSecretPostAuthMethod = "client_secret_post"

func getPrivateKeyJwtCredential(application *Application) *FederatedCredential {
	for _, credential := range application.FederatedCredentials {
		if credential != nil && credential.Issuer == application.ClientId && credential.Subject == application.ClientId {
			return credential
		}
	}
	return nil
}

// SetPrivateKeyJwtCredential trusts the keys at jwksUri for the client's private_key_jwt assertion, as a federated
// credential whose issuer and subject are the client ID, which client_assertion is checked against. The other
// federated credentials stay. An empty jwksUri takes the credential away.
func SetPrivateKeyJwtCredential(application *Application, jwksUri string) {
	credentials := []*FederatedCredential{}
	for _, credential := range application.FederatedCredentials {
		if credential != nil && credential.Issuer != application.ClientId {
			credentials = append(credentials, credential)
		}
	}
	if jwksUri != "" {
		credentials = append(credentials, &FederatedCredential{Issuer: application.ClientId, Subject: application.ClientId, JwksUri: jwksUri})
		application.TokenEndpointAuthMethod = PrivateKeyJwtAuthMethod
	}
	application.FederatedCredentials = credentials
}

// GetPrivateKeyJwtJwksUri answers where the keys of the client's private_key_jwt are, empty for a client that
// authenticates otherwise.
func GetPrivateKeyJwtJwksUri(application *Application) string {
	if application.TokenEndpointAuthMethod != PrivateKeyJwtAuthMethod {
		return ""
	}
	if credential := getPrivateKeyJwtCredential(application); credential != nil {
		return credential.JwksUri
	}
	return ""
}

// SetServiceCredential trusts the keys at jwksUri, none when it is empty, for the application of a service of Kumi.
// takesSecret says its secret is also accepted, while the service moves from the secret to the keys (ADR 42).
func SetServiceCredential(application *Application, jwksUri string, takesSecret bool) {
	SetPrivateKeyJwtCredential(application, jwksUri)
	application.TokenEndpointAuthMethod = PrivateKeyJwtAuthMethod
	if takesSecret {
		application.TokenEndpointAuthMethod = ClientSecretPostAuthMethod
	}
}

// GetServiceCredential answers what SetServiceCredential wrote.
func GetServiceCredential(application *Application) (jwksUri string, takesSecret bool) {
	if credential := getPrivateKeyJwtCredential(application); credential != nil {
		jwksUri = credential.JwksUri
	}
	return jwksUri, application.TokenEndpointAuthMethod != PrivateKeyJwtAuthMethod
}
