package domain

import (
	"strings"
	"unicode/utf8"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-events/go/actorfact"
	"github.com/kumi-blocks/libs/kumi-events/go/cloudevent"
)

// ActorName is what the audit trail shows for a person or an app of the tenant, instead of the id (ADR 27).
type ActorName struct {
	TenantID ids.UUID
	// ActorID is what the facts and the accesses carry: the sub of a person, the client id of an app.
	ActorID string
	// ActorType is cloudevent.ActorUser or cloudevent.ActorApp.
	ActorType string
	Label     string
}

// BuildPersonName answers false for a person without a display name, or whose display name is their email, which never
// goes to the trail.
func BuildPersonName(user User) (ActorName, bool) {
	label := cleanLabel(user.DisplayName)
	if label == "" || strings.EqualFold(label, strings.TrimSpace(user.Email)) {
		return ActorName{}, false
	}
	return ActorName{TenantID: user.TenantID, ActorID: user.ID.String(), ActorType: cloudevent.ActorUser, Label: label}, true
}

// BuildActorName answers false for the console, which acts only as the person who uses it, and for an app without a name.
func (a App) BuildActorName() (ActorName, bool) {
	label := cleanLabel(a.DisplayName)
	if a.Kind == AppKindConsole || label == "" {
		return ActorName{}, false
	}
	return ActorName{TenantID: a.TenantID, ActorID: a.ClientID(), ActorType: cloudevent.ActorApp, Label: label}, true
}

// cleanLabel answers the label as the fact carries it, so a stored one compares equal to the one of the directory.
func cleanLabel(label string) string {
	label = strings.TrimSpace(label)
	if utf8.RuneCountInString(label) <= actorfact.MaxLabelLength {
		return label
	}
	return strings.TrimSpace(string([]rune(label)[:actorfact.MaxLabelLength]))
}
