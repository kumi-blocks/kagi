package directory

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"

	"github.com/kumi-blocks/kagi/idp"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kumi"
	"github.com/kumi-blocks/kagi/object"
	"github.com/kumi-blocks/kagi/util"
)

// SSO implements domain.SSOAuthority with the engine's hardened OIDC client (ADR 34): PKCE S256, state and nonce on
// the way out, and on the way back the code redeemed with the client secret and the verifier, and the id token checked
// by the issuer's keys, iss, aud, the nonce taken once, Google's hd and Microsoft's directory.
type SSO struct {
	// redirectURI is the console's callback, where every provider sends the browser back.
	redirectURI string
	client      *http.Client
}

var _ domain.SSOAuthority = (*SSO)(nil)

const (
	ssoSecretBytes = 32
	ssoTimeout     = 10 * time.Second
)

// NewSSO talks to the providers only on the internet, unless allowPrivateNetworks, as the discovery of the issuer.
func NewSSO(redirectURI string, allowPrivateNetworks bool) *SSO {
	client := &http.Client{Timeout: ssoTimeout}
	if !allowPrivateNetworks {
		client = util.NewInternetOnlyHttpClient(ssoTimeout)
	}
	return &SSO{redirectURI: redirectURI, client: client}
}

func (s *SSO) StartSSO(_ context.Context, provider domain.IdentityProvider, loginHint string) (domain.SSORequest, error) {
	state, err := drawSSOSecret()
	if err != nil {
		return domain.SSORequest{}, err
	}
	nonce, err := drawSSOSecret()
	if err != nil {
		return domain.SSORequest{}, err
	}
	verifier, err := drawSSOSecret()
	if err != nil {
		return domain.SSORequest{}, err
	}
	client, err := s.buildClient(provider, domain.ReadEmailDomain(loginHint), state, nonce, verifier)
	if err != nil {
		return domain.SSORequest{}, err
	}
	authorizeURL, err := client.GetAuthUrl(loginHint)
	if err != nil {
		return domain.SSORequest{}, errors.Join(errs.New(domain.ErrSSOUnavailable, "the identity provider does not answer"), err)
	}
	sealed, err := kumi.Encrypt(kumi.PurposeSSO, provider.TenantID.String(), verifier)
	if err != nil {
		return domain.SSORequest{}, err
	}
	return domain.SSORequest{AuthorizeURL: authorizeURL, State: state, Nonce: nonce, SealedVerifier: []byte(sealed)}, nil
}

func (s *SSO) FinishSSO(_ context.Context, exchange domain.SSOExchange) (domain.FederatedClaims, error) {
	verifier, err := kumi.Decrypt(kumi.PurposeSSO, exchange.Provider.TenantID.String(), string(exchange.SealedVerifier))
	if err != nil {
		return domain.FederatedClaims{}, err
	}
	client, err := s.buildClient(exchange.Provider, exchange.Domain, "", exchange.Nonce, verifier)
	if err != nil {
		return domain.FederatedClaims{}, err
	}
	token, err := client.GetToken(exchange.Code)
	if err != nil {
		return domain.FederatedClaims{}, errors.Join(errs.New(domain.ErrIDPTokenInvalid, "the identity provider refused the code"), err)
	}
	info, err := client.GetUserInfo(token)
	if err != nil {
		return domain.FederatedClaims{}, errors.Join(errs.New(domain.ErrIDPTokenInvalid, "the id token fails its checks"), err)
	}
	issuer := info.Extra["iss"]
	if issuer != "" && !strings.Contains(issuer, "://") {
		issuer = "https://" + issuer
	}
	return domain.FederatedClaims{
		Issuer: issuer, Subject: info.Id, Email: info.Extra["email"], EmailVerified: info.Extra["email_verified"] == "true",
		HostedDomain: info.Extra["hd"], DirectoryID: info.Extra["tid"], PreferredUsername: info.Extra["preferred_username"],
	}, nil
}

// buildClient reads the provider with its client secret, which only the engine keeps.
func (s *SSO) buildClient(provider domain.IdentityProvider, emailDomain, state, nonce, verifier string) (*idp.OidcIdProvider, error) {
	stored, err := object.GetProvider(buildID(provider.ProviderKey()))
	if err != nil {
		return nil, err
	}
	if stored == nil {
		return nil, errs.Newf(errs.NotFound, "identity provider %s not found", provider.Name)
	}
	client, err := idp.NewOidcIdProvider(&idp.ProviderInfo{
		Type: stored.Type, ClientId: stored.ClientId, ClientSecret: stored.ClientSecret, Issuer: stored.IssuerUrl,
		AuthURL: stored.CustomAuthUrl, TokenURL: stored.CustomTokenUrl, UserInfoURL: stored.CustomUserInfoUrl, UserMapping: stored.UserMapping,
		DirectoryId: stored.Domain, HostedDomain: emailDomain, State: state, Nonce: nonce, CodeVerifier: verifier,
	}, s.redirectURI)
	if err != nil {
		return nil, err
	}
	client.SetHttpClient(s.client)
	return client, nil
}

func drawSSOSecret() (string, error) {
	b := make([]byte, ssoSecretBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
