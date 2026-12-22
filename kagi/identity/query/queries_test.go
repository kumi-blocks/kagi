package query_test

import (
	"context"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-core/go/page"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
	"github.com/kumi-blocks/kagi/kagi/identity/query"
)

func newQueries(env identitytest.Env) *query.Queries {
	return query.New(env.Directory, env.Links, env.Store, env.Deps.Settings.Lockout, env.Clock)
}

func tenantCtx() context.Context {
	return identitytest.WithTenant(context.Background(), identitytest.TenantID)
}

func readAll[T any](t *testing.T, list func(context.Context, page.Request) (page.Page[T], error), limit int) [][]T {
	t.Helper()
	var pages [][]T
	req := page.Request{Limit: limit, FilterHash: page.HashFilters(nil)}
	for {
		p, err := list(tenantCtx(), req)
		if err != nil {
			t.Fatal(err)
		}
		pages = append(pages, p.Items)
		if !p.HasMore {
			return pages
		}
		if req, err = page.ParseRequest("", p.NextCursor, nil); err != nil {
			t.Fatal(err)
		}
		req.Limit = limit
	}
}

func TestAPersonWithALinkSignsInThroughAProvider(t *testing.T) {
	env := identitytest.NewEnv()
	linked, elsewhere := ids.NewV7(), ids.NewV7()
	for _, id := range []ids.UUID{linked, ids.NewV7(), elsewhere, ids.NewV7()} {
		env.Directory.Users[id] = domain.User{ID: id, TenantID: identitytest.TenantID}
	}
	env.Links.Links = []domain.FederatedIdentity{
		{TenantID: identitytest.TenantID, UserID: linked, ProviderName: "corp"}, {TenantID: identitytest.PlatformID, UserID: elsewhere, ProviderName: "corp"},
	}
	q := newQueries(env)

	pages := readAll(t, q.ListUsers, 10)
	for _, u := range pages[0] {
		if u.Federated != (u.ID == linked) {
			t.Errorf("%s: federated = %v", u.ID, u.Federated)
		}
	}
	if len(pages[0]) != 4 || env.Links.Reads != 1 {
		t.Fatalf("%d people in %d reads of the links", len(pages[0]), env.Links.Reads)
	}
	if one, err := q.GetUser(tenantCtx(), linked); err != nil || !one.Federated {
		t.Fatalf("user = %+v, %v", one, err)
	}
}

func TestListUsersPagesByIDAndComputesTheLock(t *testing.T) {
	env := identitytest.NewEnv()
	for i := range 5 {
		id := ids.NewV7()
		env.Directory.Users[id] = domain.User{ID: id, TenantID: identitytest.TenantID, Username: string(rune('a' + i)), FailedSignins: 5 * (i % 2), LastFailedSigninAt: identitytest.Start}
	}
	other := ids.NewV7()
	env.Directory.Users[other] = domain.User{ID: other, TenantID: identitytest.PlatformID}

	pages := readAll(t, newQueries(env).ListUsers, 2)
	if len(pages) != 3 || len(pages[0]) != 2 || len(pages[2]) != 1 {
		t.Fatalf("pages = %v", pages)
	}
	locked, last := 0, ""
	for _, p := range pages {
		for _, u := range p {
			if u.ID.String() <= last {
				t.Fatal("not in id order")
			}
			last = u.ID.String()
			if u.Locked {
				locked++
			}
		}
	}
	if locked != 2 {
		t.Fatalf("locked = %d", locked)
	}
}

func TestGetUserAndAppsHideOtherKinds(t *testing.T) {
	env := identitytest.NewEnv()
	for _, app := range []domain.App{
		domain.BuildConsoleApp(identitytest.TenantID, "s", nil, domain.Lockout{}),
		domain.BuildM2MApp(identitytest.TenantID, domain.AdminAppID, "admin", "s", nil),
	} {
		env.Directory.Apps[app.Name()] = app
	}
	q := newQueries(env)
	if _, err := q.GetUser(tenantCtx(), ids.NewV7()); !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("err = %v", err)
	}
	if _, err := q.GetApp(tenantCtx(), domain.ConsoleAppID); !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("console answered as an app: %v", err)
	}
	app, err := q.GetApp(tenantCtx(), domain.AdminAppID)
	if err != nil || app.AppID != domain.AdminAppID {
		t.Fatalf("app = %+v, %v", app, err)
	}
	apps := readAll(t, q.ListApps, 10)
	if len(apps) != 1 || len(apps[0]) != 1 {
		t.Fatalf("apps = %v", apps)
	}
}

func TestListIdentityProvidersAndAudit(t *testing.T) {
	env := identitytest.NewEnv()
	for _, name := range []string{"b", "a", "c"} {
		env.Directory.Providers[domain.BuildProviderKey(identitytest.TenantID, name)] = domain.IdentityProvider{TenantID: identitytest.TenantID, Name: name}
	}
	q := newQueries(env)
	pages := readAll(t, q.ListIdentityProviders, 2)
	if len(pages) != 2 || pages[0][0].Name != "a" || pages[1][0].Name != "c" {
		t.Fatalf("pages = %v", pages)
	}
	if p, err := q.GetIdentityProvider(tenantCtx(), "b"); err != nil || p.Name != "b" {
		t.Fatalf("provider = %+v, %v", p, err)
	}

	gen := ids.NewGenerator(env.Clock)
	for range 3 {
		env.Clock.Advance(time.Millisecond)
		err := env.Store.RecordAudit(tenantCtx(), domain.AuditEntry{ID: gen.MustNewV7(), TenantID: identitytest.TenantID, Action: "x"})
		if err != nil {
			t.Fatal(err)
		}
	}
	audit := readAll(t, q.ListAudit, 2)
	if len(audit) != 2 || audit[0][0].ID.String() < audit[0][1].ID.String() {
		t.Fatalf("audit is newest first: %v", audit)
	}
}

func TestQueriesNeedATenant(t *testing.T) {
	q := newQueries(identitytest.NewEnv())
	if _, err := q.ListUsers(context.Background(), page.Request{Limit: 1}); !errs.HasCode(err, errs.TenantNotResolved) {
		t.Fatalf("err = %v", err)
	}
}
