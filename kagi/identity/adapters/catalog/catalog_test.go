package catalog

import (
	"bytes"
	"cmp"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"go.yaml.in/yaml/v3"

	"github.com/kumi-blocks/kagi/kagi/identity/adapters/catalog/contract"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

func TestLoadEmbeddedCatalog(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	admin, ok := c.FindProfile(domain.ProfileTenantAdmin)
	if !ok {
		t.Fatal("tenant-admin profile missing")
	}
	for _, s := range admin.Scopes {
		if s == "kagi:tenants:invite" {
			t.Fatal("tenant-admin must not manage other tenants")
		}
	}
	if err := c.ValidateScopes([]string{"kagi:users:mfa", "kagi:idps:write", "kagi:audit:read", "kura:ledgers:read"}); err != nil {
		t.Fatal(err)
	}
	if err := c.ValidateScopes([]string{"kagi:roles:read"}); !errs.HasCode(err, domain.ErrScopeNotInCatalog) {
		t.Fatalf("dropped scope accepted: %v", err)
	}
	if got := c.ListAudiences([]string{"kura:ledgers:read", "nagare:deliveries:read", "kura:holds:read"}); len(got) != 2 || got[0] != "kura" || got[1] != "nagare" {
		t.Fatalf("audiences = %v", got)
	}
}

func TestEveryScopeOfTheEmbeddedCatalogHasALabelInEnglishAndPortuguese(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, module := range c.ListModules(true) {
		for _, s := range module.Scopes {
			if s.Label.En == "" || s.Label.Pt == "" {
				t.Errorf("scope %s has no label: %+v", s.Name, s.Label)
			}
		}
	}
}

func TestAuditorOnlyReadsAndVerifiesTheTrail(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if err = c.ValidateScopes([]string{"kiroku:audit:read", "kiroku:audit:verify", "kiroku:exports:write", "kiroku:settings:write"}); err != nil {
		t.Fatal(err)
	}
	auditor, ok := c.FindProfile("auditor")
	if !ok {
		t.Fatal("auditor profile missing")
	}
	if !slices.Equal(auditor.Scopes, []string{"kiroku:audit:read", "kiroku:audit:verify"}) {
		t.Fatalf("auditor scopes = %v", auditor.Scopes)
	}
	if got := c.ListAudiences(c.ComputeEffectiveScopes([]string{"auditor"}, nil, false)); !slices.Equal(got, []string{"kanri", "kiroku"}) {
		t.Fatalf("auditor audiences = %v", got)
	}
}

// TestTenantAdminHoldsEveryScopeButThePlatformOnes follows ADR 32 section 2.4: the Kiroku exception is gone, so the
// tenant-admin exports and configures the trail too, and the profile is a rule over the catalog.
func TestTenantAdminHoldsEveryScopeButThePlatformOnes(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	admin, _ := c.FindProfile(domain.ProfileTenantAdmin)
	if admin.Rule == nil || admin.PlatformOnly {
		t.Fatalf("tenant-admin = %+v", admin)
	}
	for _, m := range c.ListModules(true) {
		for _, s := range m.Scopes {
			appOnly := !s.PlatformOnly && !c.IsHeldBy(s.Name, domain.BuildPersonHolder(false))
			if held := slices.Contains(admin.Scopes, s.Name); held == (s.PlatformOnly || s.Baseline || appOnly) {
				t.Errorf("%s: held = %v, platform only = %v, baseline = %v, app only = %v", s.Name, held, s.PlatformOnly, s.Baseline, appOnly)
			}
		}
	}
	for _, scope := range []string{"kiroku:exports:write", "kiroku:settings:write", "kura:transactions:reverse", "kagi:users:status", "kagi:profiles:write", "kagi:allowlist:write"} {
		if !slices.Contains(admin.Scopes, scope) {
			t.Errorf("tenant-admin lacks %s", scope)
		}
	}
}

func TestOnlyAWholeTenantAdminGivesAScopeThatTakesOnlyApps(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	admin, _ := c.FindProfile(domain.ProfileTenantAdmin)
	if err = c.CheckHeld([]string{"mamori:decisions:write"}, admin.Scopes); err != nil {
		t.Errorf("tenant-admin: %v", err)
	}
	for _, missing := range admin.Scopes {
		held := slices.DeleteFunc(slices.Clone(admin.Scopes), func(s string) bool { return s == missing })
		if err = c.CheckHeld([]string{"mamori:decisions:write"}, held); !errs.HasCode(err, domain.ErrScopeNotHeld) {
			t.Errorf("without %s: %v", missing, err)
		}
	}
	for _, scope := range []string{"kagi:tenants:apply", "kagi:tenants:invite", "nope:x:y"} {
		if err = c.CheckHeld([]string{scope}, admin.Scopes); !errs.HasCode(err, domain.ErrScopeNotHeld) {
			t.Errorf("%s given by a tenant-admin: %v", scope, err)
		}
	}
}

func TestViewerReadsEveryModuleOfTheTenant(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	viewer, ok := c.FindProfile("viewer")
	if !ok || viewer.PlatformOnly {
		t.Fatalf("viewer = %+v", viewer)
	}
	for _, scope := range viewer.Scopes {
		if !strings.HasSuffix(scope, ":read") {
			t.Errorf("viewer has %s", scope)
		}
	}
	for _, scope := range []string{"kura:ledgers:read", "kiroku:audit:read", "kagi:users:read", "kagi:allowlist:read", "nagare:events:read"} {
		if !slices.Contains(viewer.Scopes, scope) {
			t.Errorf("viewer lacks %s", scope)
		}
	}
	if slices.Contains(viewer.Scopes, "kagi:keys:read") || slices.Contains(viewer.Scopes, "kiroku:audit:verify") || slices.Contains(viewer.Scopes, "kanri:tenant:read") {
		t.Fatalf("viewer = %v", viewer.Scopes)
	}
}

func TestPlatformProfilesHoldOnlyPlatformScopes(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	operator, _ := c.FindProfile(domain.ProfilePlatformOperator)
	platformViewer, ok := c.FindProfile("platform-viewer")
	if !ok {
		t.Fatal("platform-viewer profile missing")
	}
	if !slices.Equal(platformViewer.Scopes, []string{"kagi:audit:read", "kagi:keys:read", "kagi:operators:read", "kanri:licenses:read", "kanri:plans:read", "kanri:tenants:read"}) {
		t.Fatalf("platform-viewer = %v", platformViewer.Scopes)
	}
	if len(operator.Scopes) != 16 || !slices.Contains(operator.Scopes, "kagi:audit:read") || !slices.Contains(operator.Scopes, "kanri:licenses:issue") || !operator.PlatformOnly || !platformViewer.PlatformOnly {
		t.Fatalf("platform-operator = %v", operator.Scopes)
	}
	if got := c.ListProfiles(false); slices.ContainsFunc(got, func(p domain.Profile) bool { return p.PlatformOnly }) {
		t.Fatalf("customer profiles = %v", got)
	}
}

func TestMarksOfTheCatalog(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"kura:transactions:write", "kura:transactions:reverse", "kura:holds:write"} {
		if s, _ := c.FindScope(name); !s.Money {
			t.Errorf("%s is not money", name)
		}
	}
	for _, name := range []string{"kura:limits:write", "kura:fees:write", "kiroku:exports:write", "kiroku:settings:write", "kagi:profiles:write", "kagi:policies:write", "kagi:allowlist:write", "kagi:users:write", "kagi:apps:write", "kagi:keys:write"} {
		if s, _ := c.FindScope(name); !s.StepUp {
			t.Errorf("%s has no step-up", name)
		}
	}
	for _, name := range []string{"kanri:tenants:write", "kanri:tenants:lifecycle", "kanri:plans:write", "kanri:licenses:issue", "kanri:extensions:write", "kagi:users:mfa", "kagi:idps:write", "kagi:messaging:write", "kagi:tenants:invite", "kagi:domains:release"} {
		if s, _ := c.FindScope(name); !s.FreshMFA || s.StepUp {
			t.Errorf("%s = %+v, want fresh_mfa alone", name, s)
		}
	}
	for _, m := range c.ListModules(true) {
		for _, s := range m.Scopes {
			if s.Separated {
				t.Errorf("%s is separated, the mark starts empty", s.Name)
			}
		}
	}
}

// TestTenantAdminReadsTheEventStream follows ADR 32 phase 1: the Nagare guards its stream with nagare:events:read, so
// the catalog must have it and the tenant-admin must hold it.
func TestTenantAdminReadsTheEventStream(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if err = c.ValidateScopes([]string{"nagare:events:read"}); err != nil {
		t.Fatal(err)
	}
	admin, _ := c.FindProfile(domain.ProfileTenantAdmin)
	if !slices.Contains(admin.Scopes, "nagare:events:read") {
		t.Fatal("tenant-admin lacks nagare:events:read")
	}
	if got := c.ListAudiences([]string{"nagare:events:read"}); !slices.Equal(got, []string{"nagare"}) {
		t.Fatalf("audiences = %v", got)
	}
}

// addCallers says who takes each scope the text only names.
func addCallers(catalog string) string {
	return strings.ReplaceAll(catalog, ":read'}", ":read', callers: [person, app], tenant: own}")
}

func TestParseRejectsBrokenCatalogs(t *testing.T) {
	cases := map[string]string{
		"yaml":          "modules: [",
		"no block":      "modules: [{module: a, scopes: [{name: 'a:b:read'}]}]",
		"duplicate":     "modules: [{module: a, block: a, scopes: [{name: 'a:b:read'}, {name: 'a:b:read'}]}]",
		"unknown scope": "modules: [{module: a, block: a, scopes: [{name: 'a:b:read'}]}]\nprofiles: [{name: tenant-admin, scopes: ['a:c:read']}]",
		"no admin":      "modules: [{module: a, block: a, scopes: [{name: 'a:b:read'}]}]\nprofiles: [{name: other, scopes: ['a:b:read']}]",
		"empty rule":    "modules: [{module: a, block: a, scopes: [{name: 'a:b:read'}]}]\nprofiles: [{name: tenant-admin, include: {modules: [z]}}]",
		"listed base":   "modules: [{module: a, block: a, scopes: [{name: 'a:b:read'}, {name: 'a:c:read'}]}]\nbaseline: ['a:b:read']\nprofiles: [{name: tenant-admin, scopes: ['a:b:read', 'a:c:read']}]",
		"platform base": "modules: [{module: a, block: a, scopes: [{name: 'a:b:read', callers: [operator], tenant: installation}, {name: 'a:c:read'}]}]\nbaseline: ['a:b:read']\nprofiles: [{name: tenant-admin, scopes: ['a:c:read']}]",
		"no callers":    "modules: [{module: a, block: a, scopes: [{name: 'a:b:read', tenant: own}]}]\nprofiles: [{name: tenant-admin, scopes: ['a:b:read']}]",
		"unknown base":  "modules: [{module: a, block: a, scopes: [{name: 'a:b:read'}]}]\nbaseline: ['a:z:read']\nprofiles: [{name: tenant-admin, scopes: ['a:b:read']}]",
	}
	for name, data := range cases {
		if _, err := Parse([]byte(addCallers(data)), nil); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

const handCatalog = "modules: [{module: p, block: p, contract: p}, {module: a, block: a, scopes: [{name: 'a:b:read', callers: [person, app], tenant: own}]}]\n" +
	"baseline: ['p:own:read']\nprofiles: [{name: tenant-admin, include: {modules: ['*'], actions: ['*']}, exclude: {marks: [platform_only]}}]"

const productP = "module: p\nscopes:\n" +
	"  - {name: 'p:own:read', description: Read your own thing, label: {en: Own, pt: Próprio}, callers: [person, app], tenant: own}\n" +
	"  - {name: 'p:things:write', description: Change things, label: {en: Things, pt: Coisas}, callers: [person, app], tenant: own, marks: [money]}\n" +
	"  - {name: 'p:all:read', description: Read everything, label: {en: All, pt: Tudo}, callers: [operator], tenant: installation, marks: [step_up]}\n"

func TestParseJoinsTheProductFilesWithTheHandCatalog(t *testing.T) {
	c, err := Parse([]byte(handCatalog), fstest.MapFS{"p.yaml": {Data: []byte(productP)}})
	if err != nil {
		t.Fatal(err)
	}
	modules := c.ListModules(true)
	if len(modules) != 2 || modules[0].Name != "p" || modules[1].Name != "a" {
		t.Fatalf("modules = %+v", modules)
	}
	tenantCallers := []auth.Caller{auth.CallerPerson, auth.CallerApp}
	want := []domain.ScopeEntry{
		{Name: "p:own:read", Description: "Read your own thing", Label: domain.ScopeLabel{En: "Own", Pt: "Próprio"}, Baseline: true, Callers: tenantCallers, Tenant: auth.ReachOwn},
		{Name: "p:things:write", Description: "Change things", Label: domain.ScopeLabel{En: "Things", Pt: "Coisas"}, Money: true, Callers: tenantCallers, Tenant: auth.ReachOwn},
		{
			Name: "p:all:read", Description: "Read everything", Label: domain.ScopeLabel{En: "All", Pt: "Tudo"}, PlatformOnly: true, StepUp: true,
			Callers: []auth.Caller{auth.CallerOperator}, Tenant: auth.ReachInstallation,
		},
	}
	if !reflect.DeepEqual(modules[0].Scopes, want) {
		t.Fatalf("scopes of the product = %+v", modules[0].Scopes)
	}
	admin, _ := c.FindProfile(domain.ProfileTenantAdmin)
	if !slices.Equal(admin.Scopes, []string{"a:b:read", "p:things:write"}) {
		t.Fatalf("tenant-admin = %v", admin.Scopes)
	}
}

func TestParseRejectsProductFilesThatDoNotFitTheHandCatalog(t *testing.T) {
	product := fstest.MapFS{"p.yaml": {Data: []byte(productP)}}
	cases := map[string]struct {
		catalog  string
		products fstest.MapFS
	}{
		"no product file":  {handCatalog, fstest.MapFS{}},
		"no products":      {handCatalog, nil},
		"other module":     {strings.Replace(handCatalog, "{module: p, block: p, contract: p}", "{module: q, block: q, contract: p}", 1), product},
		"scopes and file":  {strings.Replace(handCatalog, "contract: p}", "contract: p, scopes: [{name: 'p:x:read'}]}", 1), product},
		"unread file":      {handCatalog, fstest.MapFS{"p.yaml": product["p.yaml"], "z.yaml": {Data: []byte(strings.ReplaceAll(productP, "p:", "z:"))}}},
		"broken file":      {handCatalog, fstest.MapFS{"p.yaml": {Data: []byte("module: p\nscopes: [{name: 'p:own:read'}]")}}},
		"scope of another": {handCatalog, fstest.MapFS{"p.yaml": {Data: []byte(strings.Replace(productP, "p:things:write", "a:b:read", 1))}}},
	}
	for name, tc := range cases {
		var products fs.FS
		if tc.products != nil {
			products = tc.products
		}
		if _, err := Parse([]byte(tc.catalog), products); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// TestProductFilesAreGenerated refuses a product file edited by hand: each is exactly what the generator writes.
func TestProductFilesAreGenerated(t *testing.T) {
	entries, err := productFiles.ReadDir(productsDir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("product files = %d, %v", len(entries), err)
	}
	for _, entry := range entries {
		data, err := productFiles.ReadFile(productsDir + "/" + entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		var block yaml.Node
		if err = yaml.Unmarshal(data, &block); err != nil {
			t.Fatal(err)
		}
		document, err := yaml.Marshal(map[string]*yaml.Node{contract.Extension: block.Content[0]})
		if err != nil {
			t.Fatal(err)
		}
		generated, err := contract.Extract(document)
		if err != nil {
			t.Fatalf("%s: %v", entry.Name(), err)
		}
		if !bytes.Equal(generated, data) {
			t.Errorf("%s was edited by hand: run make contracts", entry.Name())
		}
	}
}

// TestProductFilesMatchTheContracts is the drift check of make contracts-check for a checkout that has the products
// next to it, as the development tree does.
func TestProductFilesMatchTheContracts(t *testing.T) {
	root := cmp.Or(os.Getenv("PRODUCTS_DIR"), "../../../../..")
	entries, err := productFiles.ReadDir(productsDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		product := strings.TrimSuffix(entry.Name(), ".yaml")
		source := filepath.Join(root, product, "api", "openapi", product+".v1.yaml")
		document, err := os.ReadFile(source)
		if errors.Is(err, fs.ErrNotExist) {
			t.Skipf("%s is not next to this checkout", source)
		}
		if err != nil {
			t.Fatal(err)
		}
		generated, err := contract.Extract(document)
		if err != nil {
			t.Fatalf("%s: %v", source, err)
		}
		current, _ := productFiles.ReadFile(productsDir + "/" + entry.Name())
		if !bytes.Equal(generated, current) {
			t.Errorf("products/%s differs from %s: run make contracts", entry.Name(), source)
		}
	}
}

func TestMoneyPermissionsAreInTheCatalog(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range auth.MoneyPermissions {
		if err := c.ValidateScopes([]string{string(p)}); err != nil {
			t.Errorf("money permission %s: %v", p, err)
		}
	}
	want := []string{"kura:holds:write", "kura:transactions:reverse", "kura:transactions:write", "mamori:decisions:write"}
	got := c.ListMoneyScopes()
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("money scopes = %v, want %v", got, want)
	}
}

// TestEveryPersonReadsTheirOwnTenant: the console reads the contract with kanri:tenant:read, so it is a baseline of
// every person and no system profile lists it.
func TestEveryPersonReadsTheirOwnTenant(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := c.ListBaseline(); !slices.Equal(got, []string{"kanri:tenant:read"}) {
		t.Fatalf("baseline = %v", got)
	}
	for _, p := range c.ListProfiles(true) {
		if slices.Contains(p.Scopes, "kanri:tenant:read") {
			t.Errorf("%s lists the baseline", p.Name)
		}
	}
	for _, profiles := range [][]string{nil, {"auditor"}, {"platform-viewer"}} {
		if got := c.ComputeEffectiveScopes(profiles, nil, true); !slices.Contains(got, "kanri:tenant:read") {
			t.Errorf("%v holds %v", profiles, got)
		}
	}
}

// TestTheProfilesTakeTheKanriScopesOfTheTenant reads the scopes of ADRs 39 and 41 in the contract of the Kanri: by
// their rules the tenant-admin takes both and the viewer the one that reads, and no profile of a customer has a
// platform_only scope.
func TestTheProfilesTakeTheKanriScopesOfTheTenant(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for profile, want := range map[string][]string{
		domain.ProfileTenantAdmin:      {"kanri:extensions:write", "kanri:tenant:read", "kanri:tenant_licenses:read"},
		"viewer":                       {"kanri:tenant:read", "kanri:tenant_licenses:read"},
		domain.ProfilePlatformOperator: {"kanri:tenant:read"},
	} {
		var held []string
		for _, scope := range c.ComputeEffectiveScopes([]string{profile}, nil, false) {
			if strings.HasPrefix(scope, "kanri:") {
				held = append(held, scope)
			}
		}
		if !slices.Equal(held, want) {
			t.Errorf("%s holds %v in a customer tenant, want %v", profile, held, want)
		}
	}
	for _, p := range c.ListProfiles(false) {
		for _, scope := range p.Scopes {
			if entry, ok := c.FindScope(scope); !ok || entry.PlatformOnly {
				t.Errorf("%s holds %s in a customer tenant", p.Name, scope)
			}
		}
	}
}

// TestProfileRulesReadTheFreshMFAMark lets a product declare fresh_mfa (ADR 40): the scope keeps its other marks, a rule
// may include or exclude by it, and the platform-operator still takes it by platform_only.
func TestProfileRulesReadTheFreshMFAMark(t *testing.T) {
	const hand = "modules: [{module: p, block: p, contract: p}, {module: a, block: a, scopes: [{name: 'a:b:write', callers: [person], tenant: own, fresh_mfa: true}, {name: 'a:b:read', callers: [person], tenant: own}]}]\n" +
		"profiles:\n" +
		"  - {name: tenant-admin, include: {modules: ['*']}, exclude: {marks: [platform_only, fresh_mfa]}}\n" +
		"  - {name: platform-operator, include: {marks: [platform_only]}}\n" +
		"  - {name: fresh, include: {marks: [fresh_mfa]}}"
	const product = "module: p\nscopes:\n" +
		"  - {name: 'p:plans:write', description: Change plans, label: {en: Plans, pt: Planos}, callers: [operator], tenant: installation, marks: [fresh_mfa]}\n"
	c, err := Parse([]byte(hand), fstest.MapFS{"p.yaml": {Data: []byte(product)}})
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := c.FindScope("p:plans:write"); !s.FreshMFA || !s.PlatformOnly || s.StepUp {
		t.Fatalf("p:plans:write = %+v", s)
	}
	for name, want := range map[string][]string{
		"tenant-admin": {"a:b:read"}, "platform-operator": {"p:plans:write"}, "fresh": {"a:b:write", "p:plans:write"},
	} {
		if p, _ := c.FindProfile(name); !slices.Equal(p.Scopes, want) {
			t.Errorf("%s = %v, want %v", name, p.Scopes, want)
		}
	}
}

// TestAScopeOfNoPersonAndNoAppStaysInThePlatform reads the callers of ADR 42: a scope that takes neither a person nor an
// app never reaches a customer, and the app of a service gets the ones that name it.
func TestAScopeOfNoPersonAndNoAppStaysInThePlatform(t *testing.T) {
	const hand = "modules: [{module: p, block: p, contract: p}]\nprofiles: [{name: tenant-admin, include: {modules: ['*']}, exclude: {marks: [platform_only]}}]"
	const product = "module: p\nscopes:\n" +
		"  - {name: 'p:things:read', description: Read things, label: {en: Things, pt: Coisas}, callers: [person, app], tenant: own}\n" +
		"  - {name: 'p:plans:read', description: Read plans, label: {en: Plans, pt: Planos}, callers: [operator], tenant: installation}\n" +
		"  - {name: 'p:tenants:apply', description: Apply tenants, label: {en: Tenants, pt: Tenants}, callers: ['service:kanri'], tenant: customers}\n"
	c, err := Parse([]byte(hand), fstest.MapFS{"p.yaml": {Data: []byte(product)}})
	if err != nil {
		t.Fatal(err)
	}
	if got := c.ComputeEffectiveScopes(nil, []string{"p:things:read", "p:plans:read", "p:tenants:apply"}, false); !slices.Equal(got, []string{"p:things:read"}) {
		t.Fatalf("a customer holds %v", got)
	}
	if got := c.ListServiceScopes(domain.ServiceKanri); !slices.Equal(got, []string{"p:tenants:apply"}) || len(c.ListServiceScopes("billing")) != 0 {
		t.Fatalf("the Kanri holds %v", got)
	}
}

// TestAConnectionHoldsOnlyWhatTheServiceUsesInTheTenant follows ADR 43 section 7: the app of the service in the platform
// tenant never gets a scope of tenant own, and a connection gets nothing else.
func TestAConnectionHoldsOnlyWhatTheServiceUsesInTheTenant(t *testing.T) {
	const hand = "modules: [{module: p, block: p, contract: p}]\nprofiles: [{name: tenant-admin, include: {modules: ['*']}, exclude: {marks: [platform_only]}}]"
	const product = "module: p\nscopes:\n" +
		"  - {name: 'p:things:read', description: Read things, label: {en: Things, pt: Coisas}, callers: [person, app], tenant: own}\n" +
		"  - {name: 'p:things:decide', description: Decide things, label: {en: Things, pt: Coisas}, callers: [app, 'service:kura'], tenant: own}\n" +
		"  - {name: 'p:tenants:apply', description: Apply tenants, label: {en: Tenants, pt: Tenants}, callers: ['service:kura'], tenant: customers}\n"
	c, err := Parse([]byte(hand), fstest.MapFS{"p.yaml": {Data: []byte(product)}})
	if err != nil {
		t.Fatal(err)
	}
	if got := c.ListServiceScopes(domain.ServiceKura); !slices.Equal(got, []string{"p:tenants:apply"}) {
		t.Errorf("the app of the service holds %v", got)
	}
	if got := c.ListConnectionScopes(domain.ServiceKura); !slices.Equal(got, []string{"p:things:decide"}) {
		t.Errorf("the connection holds %v", got)
	}
	if got := c.ListConnectionScopes(domain.ServiceKanri); len(got) != 0 {
		t.Errorf("the connection of the Kanri holds %v", got)
	}
	if got := c.MigrateConnection([]string{"p:things:read", "p:tenants:apply", "p:gone:read"}, domain.ServiceKura); len(got) != 0 {
		t.Errorf("a stored connection kept %v", got)
	}
}

func TestTheKanriHoldsOnlyTheStateOfTenants(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := c.ListServiceScopes(domain.ServiceKanri); !slices.Equal(got, []string{"kagi:tenants:apply"}) {
		t.Fatalf("the Kanri holds %v", got)
	}
}

func TestEveryScopeOfKagiSaysWhoTakesIt(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range c.ListModuleScopes("kagi") {
		if err := s.ToRule().Validate(); err != nil {
			t.Error(err)
		}
	}
}

func TestABYOCHasNoScopeOnCustomers(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	onCustomers := []string{"kagi:domains:release", "kagi:tenants:invite"}
	operator := domain.BuildPersonHolder(true)
	if err = c.ForInstallation(auth.InstallationSaaS).CheckGrantable(onCustomers, operator); err != nil {
		t.Fatalf("saas = %v", err)
	}
	byoc := c.ForInstallation(auth.InstallationBYOC)
	profile, _ := byoc.FindProfile(domain.ProfilePlatformOperator)
	for _, scope := range onCustomers {
		if err = byoc.CheckGrantable([]string{scope}, operator); !errs.HasCode(err, domain.ErrScopeCallerRefused) {
			t.Errorf("granting %s = %v", scope, err)
		}
		if slices.Contains(profile.Scopes, scope) || slices.Contains(byoc.ComputeEffectiveScopes(nil, []string{scope}, true), scope) {
			t.Errorf("an operator holds %s", scope)
		}
		for _, module := range byoc.ListModules(true) {
			if slices.ContainsFunc(module.Scopes, func(s domain.ScopeEntry) bool { return s.Name == scope }) {
				t.Errorf("the catalog lists %s", scope)
			}
		}
	}
	if !slices.Contains(profile.Scopes, "kagi:keys:write") {
		t.Fatalf("platform-operator = %v", profile.Scopes)
	}
	if saas, _ := c.FindProfile(domain.ProfilePlatformOperator); !slices.Contains(saas.Scopes, "kagi:tenants:invite") {
		t.Fatal("the catalog of the binary changed")
	}
}
