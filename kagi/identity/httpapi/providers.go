package httpapi

import (
	"net/http"

	"github.com/kumi-blocks/libs/kumi-core/go/page"

	identityrest "github.com/kumi-blocks/kagi/kagi/api/gen/go/identity/v1/rest"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/contract"
	"github.com/kumi-blocks/kagi/kagi/platform/contractkit"
	"github.com/kumi-blocks/kagi/kagi/platform/httpkit"
)

func (rt *Routes) createIdentityProvider(w http.ResponseWriter, r *http.Request) error {
	body, err := readProviderRequest(w, r)
	if err != nil {
		return err
	}
	provider, err := rt.useCases.CreateIdentityProvider.Execute(r.Context(), command.IdentityProviderInput{Actor: readActor(r), Provider: contract.FromIdentityProvider(body)})
	if err != nil {
		return err
	}
	return rt.respond(r.Context(), w, http.StatusCreated, contract.ToIdentityProvider(provider))
}

func (rt *Routes) listIdentityProviders(w http.ResponseWriter, r *http.Request) error {
	req, err := page.ParseQuery(r.URL.Query(), nil)
	if err != nil {
		return err
	}
	result, err := rt.useCases.Queries.ListIdentityProviders(r.Context(), req)
	if err != nil {
		return err
	}
	list := identityrest.IdentityProviderList{Data: make([]identityrest.IdentityProvider, 0, len(result.Items)), Page: contractkit.ToPage(result.Info())}
	for _, p := range result.Items {
		list.Data = append(list.Data, contract.ToIdentityProvider(p))
	}
	return rt.respond(r.Context(), w, http.StatusOK, list)
}

func (rt *Routes) getIdentityProvider(w http.ResponseWriter, r *http.Request) error {
	name, err := readProviderName(r)
	if err != nil {
		return err
	}
	provider, err := rt.useCases.Queries.GetIdentityProvider(r.Context(), name)
	if err != nil {
		return err
	}
	return rt.respond(r.Context(), w, http.StatusOK, contract.ToIdentityProvider(provider))
}

func (rt *Routes) replaceIdentityProvider(w http.ResponseWriter, r *http.Request) error {
	name, err := readProviderName(r)
	if err != nil {
		return err
	}
	body, err := readProviderRequest(w, r)
	if err != nil {
		return err
	}
	if body.Name != name {
		var problems httpkit.FieldErrors
		problems.Add("name", "must match the path")
		return problems.ToError()
	}
	provider, err := rt.useCases.ReplaceIdentityProvider.Execute(r.Context(), command.IdentityProviderInput{Actor: readActor(r), Provider: contract.FromIdentityProvider(body)})
	if err != nil {
		return err
	}
	return rt.respond(r.Context(), w, http.StatusOK, contract.ToIdentityProvider(provider))
}

func (rt *Routes) deleteIdentityProvider(w http.ResponseWriter, r *http.Request) error {
	name, err := readProviderName(r)
	if err != nil {
		return err
	}
	if err = rt.useCases.DeleteIdentityProvider.Execute(r.Context(), command.DeleteIdentityProviderInput{Actor: readActor(r), Name: name}); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func readProviderName(r *http.Request) (string, error) {
	name := r.PathValue("provider_name")
	if !providerPattern.MatchString(name) {
		var problems httpkit.FieldErrors
		problems.Add("provider_name", "must match "+providerPattern.String())
		return "", problems.ToError()
	}
	return name, nil
}

func readProviderRequest(w http.ResponseWriter, r *http.Request) (identityrest.IdentityProviderRequest, error) {
	var body identityrest.IdentityProviderRequest
	if err := httpkit.DecodeBody(w, r, &body, "name", "issuer", "client_id", "authorization_url", "token_url", "userinfo_url"); err != nil {
		return body, err
	}
	var problems httpkit.FieldErrors
	problems.CheckPattern("name", body.Name, providerPattern)
	problems.CheckLength("display_name", contractkit.FromOptional(body.DisplayName), 0, maxNameLength)
	problems.CheckLength("client_id", body.ClientId, 1, maxNameLength)
	if body.ClientSecret != nil {
		problems.CheckLength("client_secret", *body.ClientSecret, 1, maxSecretLength)
	}
	for _, f := range [][2]string{{"authorization_url", body.AuthorizationUrl}, {"issuer", body.Issuer}, {"token_url", body.TokenUrl}, {"userinfo_url", body.UserinfoUrl}} {
		problems.CheckLength(f[0], f[1], 1, maxURLLength)
		problems.CheckPattern(f[0], f[1], urlPattern)
	}
	return body, problems.ToError()
}
