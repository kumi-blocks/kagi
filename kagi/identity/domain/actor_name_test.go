package domain_test

import (
	"strings"
	"testing"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-events/go/actorfact"
	"github.com/kumi-blocks/libs/kumi-events/go/cloudevent"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

func TestTheNameOfAPersonIsNeverTheirEmail(t *testing.T) {
	user := domain.User{ID: ids.NewV7(), TenantID: ids.NewV7(), Email: "ana@acme.test"}
	for display, want := range map[string]string{
		" Ana Souza ": "Ana Souza", "": "", "  ": "", "Ana@Acme.test": "",
		strings.Repeat("é", actorfact.MaxLabelLength+1): strings.Repeat("é", actorfact.MaxLabelLength),
	} {
		user.DisplayName = display
		name, ok := domain.BuildPersonName(user)
		if ok != (want != "") || name.Label != want {
			t.Errorf("%q = %q, %v", display, name.Label, ok)
		}
		if ok && (name.ActorID != user.ID.String() || name.ActorType != cloudevent.ActorUser || name.TenantID != user.TenantID) {
			t.Errorf("name = %+v", name)
		}
	}
}

func TestAnAppIsNamedByItsClientIDAndTheConsoleIsNot(t *testing.T) {
	tenant := ids.NewV7()
	name, ok := domain.BuildM2MApp(tenant, "app", "ERP", "", nil).BuildActorName()
	if !ok || name != (domain.ActorName{TenantID: tenant, ActorID: tenant.String() + ".app", ActorType: cloudevent.ActorApp, Label: "ERP"}) {
		t.Fatalf("name = %+v, %v", name, ok)
	}
	if _, ok = domain.BuildConsoleApp(tenant, "", nil, domain.Lockout{}).BuildActorName(); ok {
		t.Fatal("the console has a name")
	}
}
