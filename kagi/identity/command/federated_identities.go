package command

import (
	"context"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

type UnlinkFederatedIdentityInput struct {
	Actor        domain.Actor
	UserID       ids.UUID
	ProviderName string
}

type UnlinkFederatedIdentity struct{ d Deps }

func NewUnlinkFederatedIdentity(d Deps) *UnlinkFederatedIdentity {
	return &UnlinkFederatedIdentity{d: d}
}

// Execute removes the person's link to the provider's account, for an account that changed or was wrong: the next
// sign-in links again by the rules of the first (ADR 34 point 2). It takes who holds the person's scopes.
func (uc *UnlinkFederatedIdentity) Execute(ctx context.Context, in UnlinkFederatedIdentityInput) (err error) {
	ctx, span := startSpan(ctx, "unlink_federated_identity")
	defer func() { endSpan(span, err) }()

	c := change{
		actor: in.Actor, action: domain.ActionUserSSOUnlinked, targetType: domain.TargetUser, targetID: in.UserID.String(),
		details: map[string]any{"provider": in.ProviderName},
	}
	user, err := findUser(ctx, uc.d, in.UserID)
	if err == nil {
		err = uc.d.checkOutranks(ctx, in.Actor, user)
	}
	return uc.d.finish(ctx, c, err, func(ctx context.Context) error {
		return uc.d.FederatedIdentities.DeleteFederatedIdentity(ctx, in.UserID, in.ProviderName)
	})
}
