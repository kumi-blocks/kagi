// Package identitytest has in-memory fakes of the identity ports for the unit tests.
package identitytest

import (
	"context"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// Directory is a fake of the identity engine's directory. Fail makes the next call of the named method fail with the error.
type Directory struct {
	mu        sync.Mutex
	Orgs      map[ids.UUID]domain.Organization
	Apps      map[string]domain.App
	Users     map[ids.UUID]domain.User
	Providers map[string]domain.IdentityProvider
	Certs     map[string]domain.SigningCert
	Sent      []SentMessage
	Calls     []string
	failures  map[string]error
	settings  map[ids.UUID]*tenantSettings
	// Profiles are the tenants' own profiles by tenant and name.
	Profiles map[ids.UUID]map[string]domain.TenantProfile
	// Systems are the system settings the tenants saved.
	Systems map[ids.UUID]domain.SystemSettings
	// Allowlists are the IP allowlists of the tenants.
	Allowlists map[ids.UUID]domain.IPAllowlist
	// MFAPolicies are the second factor policies of the tenants; a tenant without one requires it.
	MFAPolicies map[ids.UUID]domain.MFAPolicy
	// SSOPolicies are the SSO policies of the tenants; a tenant without one is optional.
	SSOPolicies map[ids.UUID]domain.SSOPolicy
	// ClearedPasswords are the people whose password was made unusable.
	ClearedPasswords []ids.UUID
	// SignedIn are the tenants whose people signed in before Kagi recorded it.
	SignedIn map[ids.UUID]bool
}

var _ domain.Directory = (*Directory)(nil)

func NewDirectory() *Directory {
	return &Directory{
		Orgs: map[ids.UUID]domain.Organization{}, SignedIn: map[ids.UUID]bool{}, Apps: map[string]domain.App{}, Users: map[ids.UUID]domain.User{},
		Providers: map[string]domain.IdentityProvider{}, Certs: map[string]domain.SigningCert{}, failures: map[string]error{},
		MFAPolicies: map[ids.UUID]domain.MFAPolicy{}, SSOPolicies: map[ids.UUID]domain.SSOPolicy{}, Allowlists: map[ids.UUID]domain.IPAllowlist{}, Systems: map[ids.UUID]domain.SystemSettings{}, Profiles: map[ids.UUID]map[string]domain.TenantProfile{},
	}
}

func (c *Directory) Fail(method string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failures[method] = err
}

func (c *Directory) record(method string) error {
	c.Calls = append(c.Calls, method)
	if err, ok := c.failures[method]; ok {
		delete(c.failures, method)
		return err
	}
	return nil
}

func (c *Directory) EnsureOrganization(_ context.Context, org domain.Organization) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("EnsureOrganization"); err != nil {
		return err
	}
	c.Orgs[org.TenantID] = org
	if org.MFALocked {
		delete(c.MFAPolicies, org.TenantID)
	}
	return nil
}

func (c *Directory) FindSystemSettings(_ context.Context, tenantID ids.UUID) (domain.SystemSettings, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("FindSystemSettings"); err != nil {
		return domain.SystemSettings{}, err
	}
	if s, ok := c.Systems[tenantID]; ok {
		return s, nil
	}
	return domain.SystemSettings{TimeZone: domain.DefaultTimeZone}, nil
}

func (c *Directory) SaveSystemSettings(_ context.Context, tenantID ids.UUID, settings domain.SystemSettings) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("SaveSystemSettings"); err != nil {
		return err
	}
	c.Systems[tenantID] = settings
	return nil
}

func (c *Directory) FindIPAllowlist(_ context.Context, tenantID ids.UUID) (domain.IPAllowlist, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("FindIPAllowlist"); err != nil {
		return nil, err
	}
	return slices.Clone(c.Allowlists[tenantID]), nil
}

func (c *Directory) SaveIPAllowlist(_ context.Context, tenantID ids.UUID, allowlist domain.IPAllowlist) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("SaveIPAllowlist"); err != nil {
		return err
	}
	c.Allowlists[tenantID] = slices.Clone(allowlist)
	return nil
}

func (c *Directory) FindMFAPolicy(_ context.Context, tenantID ids.UUID) (domain.MFAPolicy, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("FindMFAPolicy"); err != nil {
		return "", err
	}
	if policy, ok := c.MFAPolicies[tenantID]; ok {
		return policy, nil
	}
	return domain.MFAPolicyRequired, nil
}

func (c *Directory) SaveMFAPolicy(_ context.Context, tenantID ids.UUID, policy domain.MFAPolicy) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("SaveMFAPolicy"); err != nil {
		return err
	}
	c.MFAPolicies[tenantID] = policy
	return nil
}

func (c *Directory) SetOrganizationEnabled(_ context.Context, tenantID ids.UUID, enabled bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("SetOrganizationEnabled"); err != nil {
		return err
	}
	org, ok := c.Orgs[tenantID]
	if !ok {
		return errs.Newf(errs.NotFound, "organization %s not found", tenantID)
	}
	org.Enabled = enabled
	c.Orgs[tenantID] = org
	return nil
}

func (c *Directory) ListProfiles(_ context.Context, tenantID ids.UUID) ([]domain.TenantProfile, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("ListProfiles"); err != nil {
		return nil, err
	}
	profiles := slices.Collect(maps.Values(c.Profiles[tenantID]))
	slices.SortFunc(profiles, func(x, y domain.TenantProfile) int { return strings.Compare(x.Name, y.Name) })
	return profiles, nil
}

func (c *Directory) FindProfile(_ context.Context, tenantID ids.UUID, name string) (domain.TenantProfile, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("FindProfile"); err != nil {
		return domain.TenantProfile{}, err
	}
	p, ok := c.Profiles[tenantID][name]
	if !ok {
		return domain.TenantProfile{}, errs.Newf(errs.NotFound, "profile %s not found", name)
	}
	return p, nil
}

func (c *Directory) AddProfile(_ context.Context, tenantID ids.UUID, profile domain.TenantProfile) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("AddProfile"); err != nil {
		return err
	}
	if _, ok := c.Profiles[tenantID][profile.Name]; ok {
		return errs.Newf(errs.Conflict, "profile %s exists", profile.Name)
	}
	if c.Profiles[tenantID] == nil {
		c.Profiles[tenantID] = map[string]domain.TenantProfile{}
	}
	c.Profiles[tenantID][profile.Name] = profile
	return nil
}

func (c *Directory) UpdateProfile(_ context.Context, tenantID ids.UUID, profile domain.TenantProfile) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("UpdateProfile"); err != nil {
		return err
	}
	current, ok := c.Profiles[tenantID][profile.Name]
	if !ok {
		return errs.Newf(errs.NotFound, "profile %s not found", profile.Name)
	}
	profile.CreatedAt = current.CreatedAt
	c.Profiles[tenantID][profile.Name] = profile
	return nil
}

func (c *Directory) DeleteProfile(_ context.Context, tenantID ids.UUID, name string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("DeleteProfile"); err != nil {
		return err
	}
	if _, ok := c.Profiles[tenantID][name]; !ok {
		return errs.Newf(errs.NotFound, "profile %s not found", name)
	}
	delete(c.Profiles[tenantID], name)
	return nil
}

func (c *Directory) FindApp(_ context.Context, tenantID ids.UUID, appID string) (domain.App, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("FindApp"); err != nil {
		return domain.App{}, err
	}
	app, ok := c.Apps[domain.BuildAppName(tenantID, appID)]
	if !ok {
		return domain.App{}, errs.Newf(errs.NotFound, "app %s not found", appID)
	}
	app.ClientSecret = ""
	return app, nil
}

func (c *Directory) RotateAppSecret(_ context.Context, app domain.App, secret string, previousUntil time.Time) error {
	return c.changeAppSecret("RotateAppSecret", app, func(stored *domain.App) {
		stored.ClientSecret, stored.PreviousSecretExpiresAt = secret, previousUntil
	})
}

func (c *Directory) EndPreviousAppSecret(_ context.Context, app domain.App) error {
	return c.changeAppSecret("EndPreviousAppSecret", app, func(stored *domain.App) { stored.PreviousSecretExpiresAt = time.Time{} })
}

func (c *Directory) changeAppSecret(call string, app domain.App, change func(stored *domain.App)) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record(call); err != nil {
		return err
	}
	stored, ok := c.Apps[app.Name()]
	if !ok {
		return errs.Newf(errs.NotFound, "app %s not found", app.AppID)
	}
	change(&stored)
	c.Apps[app.Name()] = stored
	return nil
}

func (c *Directory) ListApps(_ context.Context, tenantID ids.UUID) ([]domain.App, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("ListApps"); err != nil {
		return nil, err
	}
	var apps []domain.App
	for _, app := range c.Apps {
		if app.TenantID == tenantID {
			app.ClientSecret = ""
			apps = append(apps, app)
		}
	}
	return apps, nil
}

func (c *Directory) AddApp(_ context.Context, app domain.App) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("AddApp"); err != nil {
		return err
	}
	if _, ok := c.Apps[app.Name()]; ok {
		return errs.Newf(errs.Conflict, "app %s exists", app.AppID)
	}
	c.Apps[app.Name()] = app
	return nil
}

func (c *Directory) UpdateApp(_ context.Context, app domain.App) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("UpdateApp"); err != nil {
		return err
	}
	current, ok := c.Apps[app.Name()]
	if !ok {
		return errs.Newf(errs.NotFound, "app %s not found", app.AppID)
	}
	if app.ClientSecret == "" {
		app.ClientSecret = current.ClientSecret
	}
	c.Apps[app.Name()] = app
	return nil
}

func (c *Directory) DeleteApp(_ context.Context, tenantID ids.UUID, appID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("DeleteApp"); err != nil {
		return err
	}
	name := domain.BuildAppName(tenantID, appID)
	if _, ok := c.Apps[name]; !ok {
		return errs.Newf(errs.NotFound, "app %s not found", appID)
	}
	delete(c.Apps, name)
	return nil
}

func (c *Directory) FindUser(_ context.Context, tenantID, userID ids.UUID) (domain.User, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("FindUser"); err != nil {
		return domain.User{}, err
	}
	user, ok := c.Users[userID]
	if !ok || user.TenantID != tenantID {
		return domain.User{}, errs.Newf(errs.NotFound, "user %s not found", userID)
	}
	return user, nil
}

func (c *Directory) ListUsers(_ context.Context, tenantID ids.UUID) ([]domain.User, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("ListUsers"); err != nil {
		return nil, err
	}
	var users []domain.User
	for _, u := range c.Users {
		if u.TenantID == tenantID {
			users = append(users, u)
		}
	}
	return users, nil
}

func (c *Directory) ListActorNames(_ context.Context, tenantID ids.UUID) ([]domain.ActorName, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("ListActorNames"); err != nil {
		return nil, err
	}
	var names []domain.ActorName
	for _, u := range c.Users {
		if name, ok := domain.BuildPersonName(u); ok && u.TenantID == tenantID {
			names = append(names, name)
		}
	}
	for _, a := range c.Apps {
		if name, ok := a.BuildActorName(); ok && a.TenantID == tenantID {
			names = append(names, name)
		}
	}
	return names, nil
}

func (c *Directory) HasSignedIn(_ context.Context, tenantID ids.UUID) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("HasSignedIn"); err != nil {
		return false, err
	}
	return c.SignedIn[tenantID], nil
}

func (c *Directory) AddUser(_ context.Context, user domain.User) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("AddUser"); err != nil {
		return err
	}
	for _, u := range c.Users {
		if u.TenantID == user.TenantID && u.Username == user.Username {
			return errs.Newf(errs.Conflict, "user %s exists", user.Username)
		}
	}
	user.Password = ""
	c.Users[user.ID] = user
	return nil
}

func (c *Directory) updateUser(method string, user domain.User, change func(*domain.User)) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record(method); err != nil {
		return err
	}
	current, ok := c.Users[user.ID]
	if !ok {
		return errs.Newf(errs.NotFound, "user %s not found", user.ID)
	}
	change(&current)
	c.Users[user.ID] = current
	return nil
}

func (c *Directory) UpdateUserAccess(_ context.Context, user domain.User) error {
	return c.updateUser("UpdateUserAccess", user, func(u *domain.User) {
		u.Profiles, u.Scopes, u.EffectiveScopes = slices.Clone(user.Profiles), slices.Clone(user.Scopes), slices.Clone(user.EffectiveScopes)
	})
}

func (c *Directory) UnlockUser(_ context.Context, user domain.User) error {
	return c.updateUser("UnlockUser", user, func(u *domain.User) { u.FailedSignins = 0 })
}

func (c *Directory) FindSSOPolicy(_ context.Context, tenantID ids.UUID) (domain.SSOPolicy, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("FindSSOPolicy"); err != nil {
		return "", err
	}
	if policy, ok := c.SSOPolicies[tenantID]; ok {
		return policy, nil
	}
	return domain.SSOPolicyOptional, nil
}

func (c *Directory) SaveSSOPolicy(_ context.Context, tenantID ids.UUID, policy domain.SSOPolicy) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("SaveSSOPolicy"); err != nil {
		return err
	}
	c.SSOPolicies[tenantID] = policy
	return nil
}

func (c *Directory) SaveUserBreakGlass(_ context.Context, user domain.User) error {
	return c.updateUser("SaveUserBreakGlass", user, func(u *domain.User) { u.BreakGlass = user.BreakGlass })
}

func (c *Directory) ClearUserPassword(_ context.Context, user domain.User) error {
	return c.updateUser("ClearUserPassword", user, func(u *domain.User) {
		c.ClearedPasswords = append(c.ClearedPasswords, u.ID)
		u.TemporaryPasswordExpiresAt = time.Time{}
	})
}

func (c *Directory) DisableUser(_ context.Context, user domain.User) error {
	return c.updateUser("DisableUser", user, func(u *domain.User) { u.Enabled = false })
}

func (c *Directory) EnableUser(_ context.Context, user domain.User) error {
	return c.updateUser("EnableUser", user, func(u *domain.User) { u.Enabled = true })
}

func (c *Directory) CheckUserAvailable(_ context.Context, tenantID ids.UUID, username, email string, except ids.UUID) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("CheckUserAvailable"); err != nil {
		return err
	}
	for id, u := range c.Users {
		switch {
		case id == except:
		case u.TenantID == tenantID && u.Username == username:
			return errs.Newf(errs.Conflict, "user %s exists", username)
		case email != "" && domain.NormalizeEmail(u.Email) == email:
			return errs.New(domain.ErrEmailUnavailable, "another person already has the email")
		}
	}
	return nil
}

func (c *Directory) DeleteUser(_ context.Context, tenantID, userID ids.UUID) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("DeleteUser"); err != nil {
		return err
	}
	if c.Users[userID].TenantID == tenantID {
		delete(c.Users, userID)
	}
	return nil
}

func (c *Directory) ResetUserMFA(_ context.Context, user domain.User) error {
	return c.updateUser("ResetUserMFA", user, func(u *domain.User) { u.MFAEnrolled = false })
}

func (c *Directory) FindIdentityProvider(_ context.Context, tenantID ids.UUID, name string) (domain.IdentityProvider, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("FindIdentityProvider"); err != nil {
		return domain.IdentityProvider{}, err
	}
	p, ok := c.Providers[domain.BuildProviderKey(tenantID, name)]
	if !ok {
		return domain.IdentityProvider{}, errs.Newf(errs.NotFound, "identity provider %s not found", name)
	}
	p.ClientSecret = ""
	return p, nil
}

func (c *Directory) ListIdentityProviders(_ context.Context, tenantID ids.UUID) ([]domain.IdentityProvider, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("ListIdentityProviders"); err != nil {
		return nil, err
	}
	var list []domain.IdentityProvider
	for _, p := range c.Providers {
		if p.TenantID == tenantID {
			p.ClientSecret = ""
			list = append(list, p)
		}
	}
	return list, nil
}

func (c *Directory) AddIdentityProvider(_ context.Context, provider domain.IdentityProvider) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("AddIdentityProvider"); err != nil {
		return err
	}
	if _, ok := c.Providers[provider.ProviderKey()]; ok {
		return errs.Newf(errs.Conflict, "identity provider %s exists", provider.Name)
	}
	c.Providers[provider.ProviderKey()] = provider
	return nil
}

func (c *Directory) UpdateIdentityProvider(_ context.Context, provider domain.IdentityProvider) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("UpdateIdentityProvider"); err != nil {
		return err
	}
	current, ok := c.Providers[provider.ProviderKey()]
	if !ok {
		return errs.Newf(errs.NotFound, "identity provider %s not found", provider.Name)
	}
	if provider.ClientSecret == "" {
		provider.ClientSecret = current.ClientSecret
	}
	c.Providers[provider.ProviderKey()] = provider
	return nil
}

func (c *Directory) DeleteIdentityProvider(_ context.Context, tenantID ids.UUID, name string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("DeleteIdentityProvider"); err != nil {
		return err
	}
	delete(c.Providers, domain.BuildProviderKey(tenantID, name))
	return nil
}

func (c *Directory) FindSigningCert(_ context.Context, name string) (domain.SigningCert, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("FindSigningCert"); err != nil {
		return domain.SigningCert{}, err
	}
	cert, ok := c.Certs[name]
	if !ok {
		return domain.SigningCert{}, errs.Newf(errs.NotFound, "cert %s not found", name)
	}
	return cert, nil
}

func (c *Directory) AddSigningCert(_ context.Context, cert domain.SigningCert) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("AddSigningCert"); err != nil {
		return err
	}
	c.Certs[cert.Name] = cert
	return nil
}

func (c *Directory) UpdateSigningCert(_ context.Context, cert domain.SigningCert) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.record("UpdateSigningCert"); err != nil {
		return err
	}
	c.Certs[cert.Name] = cert
	return nil
}
