package httpapi

import (
	"context"
	"net/http"
	"regexp"

	"github.com/kumi-blocks/libs/kumi-core/go/page"

	identityrest "github.com/kumi-blocks/kagi/kagi/api/gen/go/identity/v1/rest"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/contract"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/platform/contractkit"
	"github.com/kumi-blocks/kagi/kagi/platform/httpkit"
)

const (
	maxNameLength    = 100
	maxURLLength     = 200
	maxSecretLength  = 500
	maxPasswordBytes = 200
	maxScopes        = 200
	maxProfiles      = 20
	cacheNoStore     = "no-store"
)

var (
	usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,99}$`)
	emailPattern    = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
	providerPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,29}$`)
	appIDPattern    = regexp.MustCompile(`^(admin|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`)
	urlPattern      = regexp.MustCompile(`^https?://[^\s]+$`)
)

func (rt *Routes) createUser(w http.ResponseWriter, r *http.Request) error {
	var body identityrest.CreateUserRequest
	if err := httpkit.DecodeBody(w, r, &body, "username", "password"); err != nil {
		return err
	}
	var problems httpkit.FieldErrors
	problems.CheckPattern("username", body.Username, usernamePattern)
	problems.CheckLength("password", body.Password, 1, maxPasswordBytes)
	displayName := contractkit.FromOptional(body.DisplayName)
	problems.CheckLength("display_name", displayName, 0, maxNameLength)
	email := ""
	if body.Email != nil {
		email = string(*body.Email)
		problems.CheckPattern("email", email, emailPattern)
	}
	profiles, scopes := readList(body.Profiles), readList(body.Scopes)
	checkAccess(&problems, profiles, scopes)
	if err := problems.ToError(); err != nil {
		return err
	}
	user, err := rt.useCases.CreateUser.Execute(r.Context(), command.CreateUserInput{
		Actor: readActor(r), Username: body.Username, DisplayName: displayName, Email: email, Password: body.Password,
		Profiles: profiles, Scopes: scopes,
	})
	if err != nil {
		return err
	}
	return rt.respond(r.Context(), w, http.StatusCreated, contract.ToUser(rt.useCases.Queries.ToUserView(user)))
}

func (rt *Routes) listUsers(w http.ResponseWriter, r *http.Request) error {
	req, err := page.ParseQuery(r.URL.Query(), nil)
	if err != nil {
		return err
	}
	result, err := rt.useCases.Queries.ListUsers(r.Context(), req)
	if err != nil {
		return err
	}
	list := identityrest.UserList{Data: make([]identityrest.User, 0, len(result.Items)), Page: contractkit.ToPage(result.Info())}
	for _, u := range result.Items {
		list.Data = append(list.Data, contract.ToUser(u))
	}
	return rt.respond(r.Context(), w, http.StatusOK, list)
}

func (rt *Routes) getUser(w http.ResponseWriter, r *http.Request) error {
	id, err := httpkit.ReadPathID(r, "user_id")
	if err != nil {
		return err
	}
	user, err := rt.useCases.Queries.GetUser(r.Context(), id)
	if err != nil {
		return err
	}
	return rt.respond(r.Context(), w, http.StatusOK, contract.ToUser(user))
}

func (rt *Routes) updateUserAccess(w http.ResponseWriter, r *http.Request) error {
	id, err := httpkit.ReadPathID(r, "user_id")
	if err != nil {
		return err
	}
	var body identityrest.UpdateUserAccessRequest
	if err = httpkit.DecodeBody(w, r, &body, "profiles", "scopes"); err != nil {
		return err
	}
	var problems httpkit.FieldErrors
	checkAccess(&problems, body.Profiles, body.Scopes)
	if err = problems.ToError(); err != nil {
		return err
	}
	user, err := rt.useCases.UpdateUserAccess.Execute(r.Context(), command.UpdateUserAccessInput{
		Actor: readActor(r), UserID: id, Profiles: body.Profiles, Scopes: body.Scopes,
	})
	if err != nil {
		return err
	}
	return rt.respond(r.Context(), w, http.StatusOK, contract.ToUser(rt.useCases.Queries.ToUserView(user)))
}

func (rt *Routes) unlockUser(w http.ResponseWriter, r *http.Request) error {
	return rt.runUserAction(w, r, rt.useCases.UnlockUser.Execute)
}

func (rt *Routes) disableUser(w http.ResponseWriter, r *http.Request) error {
	return rt.runUserAction(w, r, rt.useCases.DisableUser.Execute)
}

func (rt *Routes) resetUserMFA(w http.ResponseWriter, r *http.Request) error {
	return rt.runUserAction(w, r, rt.useCases.ResetUserMFA.Execute)
}

type userAction func(ctx context.Context, in command.UserActionInput) (domain.User, error)

func (rt *Routes) runUserAction(w http.ResponseWriter, r *http.Request, action userAction) error {
	id, err := httpkit.ReadPathID(r, "user_id")
	if err != nil {
		return err
	}
	user, err := action(r.Context(), command.UserActionInput{Actor: readActor(r), UserID: id})
	if err != nil {
		return err
	}
	return rt.respond(r.Context(), w, http.StatusOK, contract.ToUser(rt.useCases.Queries.ToUserView(user)))
}

func (rt *Routes) createApp(w http.ResponseWriter, r *http.Request) error {
	var body identityrest.CreateAppRequest
	if err := httpkit.DecodeBody(w, r, &body, "name", "scopes"); err != nil {
		return err
	}
	var problems httpkit.FieldErrors
	problems.CheckLength("name", body.Name, 1, maxNameLength)
	checkAccess(&problems, nil, body.Scopes)
	if err := problems.ToError(); err != nil {
		return err
	}
	app, err := rt.useCases.CreateApp.Execute(r.Context(), command.CreateAppInput{Actor: readActor(r), Name: body.Name, Scopes: body.Scopes})
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", cacheNoStore)
	return rt.respond(r.Context(), w, http.StatusCreated, contract.ToAppWithSecret(app, rt.useCases.Catalog))
}

func (rt *Routes) listApps(w http.ResponseWriter, r *http.Request) error {
	req, err := page.ParseQuery(r.URL.Query(), nil)
	if err != nil {
		return err
	}
	result, err := rt.useCases.Queries.ListApps(r.Context(), req)
	if err != nil {
		return err
	}
	list := identityrest.AppList{Data: make([]identityrest.App, 0, len(result.Items)), Page: contractkit.ToPage(result.Info())}
	for _, app := range result.Items {
		list.Data = append(list.Data, contract.ToApp(app, rt.useCases.Catalog))
	}
	return rt.respond(r.Context(), w, http.StatusOK, list)
}

func (rt *Routes) getApp(w http.ResponseWriter, r *http.Request) error {
	appID, err := readAppID(r)
	if err != nil {
		return err
	}
	app, err := rt.useCases.Queries.GetApp(r.Context(), appID)
	if err != nil {
		return err
	}
	return rt.respond(r.Context(), w, http.StatusOK, contract.ToApp(app, rt.useCases.Catalog))
}

func (rt *Routes) replaceAppScopes(w http.ResponseWriter, r *http.Request) error {
	appID, err := readAppID(r)
	if err != nil {
		return err
	}
	var body identityrest.ReplaceAppScopesRequest
	if err = httpkit.DecodeBody(w, r, &body, "scopes"); err != nil {
		return err
	}
	var problems httpkit.FieldErrors
	checkAccess(&problems, nil, body.Scopes)
	if err = problems.ToError(); err != nil {
		return err
	}
	app, err := rt.useCases.ReplaceAppScopes.Execute(r.Context(), command.ReplaceAppScopesInput{Actor: readActor(r), AppID: appID, Scopes: body.Scopes})
	if err != nil {
		return err
	}
	return rt.respond(r.Context(), w, http.StatusOK, contract.ToApp(app, rt.useCases.Catalog))
}

func (rt *Routes) deleteApp(w http.ResponseWriter, r *http.Request) error {
	appID, err := readAppID(r)
	if err != nil {
		return err
	}
	if err = rt.useCases.DeleteApp.Execute(r.Context(), command.DeleteAppInput{Actor: readActor(r), AppID: appID}); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (rt *Routes) createTenantAdminApp(w http.ResponseWriter, r *http.Request) error {
	tenantID, err := httpkit.ReadPathID(r, "tenant_id")
	if err != nil {
		return err
	}
	var body identityrest.CreateAdminAppRequest
	if err = httpkit.DecodeBody(w, r, &body, "name"); err != nil {
		return err
	}
	var problems httpkit.FieldErrors
	problems.CheckLength("name", body.Name, 1, maxNameLength)
	if err = problems.ToError(); err != nil {
		return err
	}
	app, err := rt.useCases.CreateAdminApp.Execute(r.Context(), command.CreateAdminAppInput{Actor: readActor(r), TenantID: tenantID, Name: body.Name})
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", cacheNoStore)
	return rt.respond(r.Context(), w, http.StatusCreated, contract.ToAppWithSecret(app, rt.useCases.Catalog))
}

func (rt *Routes) getScopeCatalog(w http.ResponseWriter, r *http.Request) error {
	return rt.respond(r.Context(), w, http.StatusOK, contract.ToScopeCatalog(rt.useCases.Catalog))
}

func (rt *Routes) listAudit(w http.ResponseWriter, r *http.Request) error {
	req, err := page.ParseQuery(r.URL.Query(), nil)
	if err != nil {
		return err
	}
	result, err := rt.useCases.Queries.ListAudit(r.Context(), req)
	if err != nil {
		return err
	}
	list := identityrest.AuditEntryList{Data: make([]identityrest.AuditEntry, 0, len(result.Items)), Page: contractkit.ToPage(result.Info())}
	for _, e := range result.Items {
		list.Data = append(list.Data, contract.ToAuditEntry(e))
	}
	return rt.respond(r.Context(), w, http.StatusOK, list)
}

func readAppID(r *http.Request) (string, error) {
	appID := r.PathValue("app_id")
	if !appIDPattern.MatchString(appID) {
		var problems httpkit.FieldErrors
		problems.Add("app_id", "must be admin or a UUID")
		return "", problems.ToError()
	}
	return appID, nil
}

func checkAccess(problems *httpkit.FieldErrors, profiles, scopes []string) {
	if len(profiles) > maxProfiles {
		problems.Add("profiles", "must have at most 20 items")
	}
	if len(scopes) > maxScopes {
		problems.Add("scopes", "must have at most 200 items")
	}
}

func readList(values *[]string) []string {
	if values == nil {
		return nil
	}
	return *values
}
