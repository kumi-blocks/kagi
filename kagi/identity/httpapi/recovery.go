package httpapi

import (
	"context"
	"net/http"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/errcodes"
	"github.com/kumi-blocks/kagi/kagi/identity/query"
)

const (
	recoveryPath         = "/v1/recovery"
	recoveryRead         = "kagi:recovery:read"
	recoveryWrite        = "kagi:recovery:write"
	customerRecoveryPath = "/v1/tenants/{tenant_id}/recovery"
	recoverScope         = "kagi:tenants:recover"
	recoveryRules        = "The link works 72 hours after the recovery starts, once, and any admin cancels it meanwhile. "
)

type recoveryContactBody struct {
	Email string    `json:"email"`
	SetBy string    `json:"set_by" doc:"Subject of the admin who registered it"`
	SetAt time.Time `json:"set_at"`
}

type recoveryBody struct {
	ID          string     `json:"id" format:"uuid"`
	Status      string     `json:"status" enum:"waiting,usable,expired,accepted,cancelled" doc:"waiting: the link does not work yet. usable: it works until expires_at"`
	RequestedAt time.Time  `json:"requested_at"`
	UsableAt    time.Time  `json:"usable_at" doc:"When the link starts to work"`
	ExpiresAt   time.Time  `json:"expires_at"`
	CancelledAt *time.Time `json:"cancelled_at,omitempty"`
	AcceptedAt  *time.Time `json:"accepted_at,omitempty"`
}

type tenantRecoveryOutput struct {
	Body struct {
		Available  bool                 `json:"available" doc:"false where the installation's configuration recovers the tenant: a BYOC and the platform tenant"`
		Contact    *recoveryContactBody `json:"contact,omitempty"`
		Recovery   *recoveryBody        `json:"recovery,omitempty" doc:"The last one the platform started"`
		Admins     int                  `json:"admins" doc:"Enabled people with the tenant-admin"`
		NeedsSetup bool                 `json:"needs_setup" doc:"One admin and no contact: losing that access has no way back. Register a contact or add a second admin"`
	}
}

type recoveryContactOutput struct {
	Body recoveryContactBody
}

type saveRecoveryContactInput struct {
	Body struct {
		Email string `json:"email" format:"email" maxLength:"100" doc:"Who gets the link. Not the email of a person of another tenant"`
	}
}

type customerRecoveryPathInput struct {
	TenantID string `path:"tenant_id" format:"uuid" doc:"Customer tenant"`
}

type customerRecoveryOutput struct {
	Body struct {
		HasContact bool          `json:"has_contact" doc:"The tenant registered a contact, whose address is never answered. Without one the platform cannot recover it"`
		Recovery   *recoveryBody `json:"recovery,omitempty" doc:"The last one the platform started"`
	}
}

type recoveryOutput struct {
	Body recoveryBody
}

type acceptRecoveryInput struct {
	Body struct {
		RecoveryToken string `json:"recovery_token" minLength:"1" maxLength:"100" doc:"The token of the recovery's link"`
		NewPassword   string `json:"new_password" minLength:"1" maxLength:"200"`
	}
}

func (r registrar) registerRecovery() {
	register(r, operation{
		id: "getRecovery", method: http.MethodGet, path: recoveryPath, summary: "Read how the tenant recovers its access",
		description: "The contact, the last recovery and whether the tenant would be left without a way back.",
		tag:         tagRecovery, scope: recoveryRead, surface: surfaceQuery,
	}, func(ctx context.Context, _ *struct{}) (*tenantRecoveryOutput, error) {
		view, err := r.uc.Recoveries.GetTenantRecovery(ctx)
		if err != nil {
			return nil, err
		}
		out := &tenantRecoveryOutput{}
		out.Body.Available, out.Body.Admins, out.Body.NeedsSetup, out.Body.Recovery = view.Available, view.Admins, view.NeedsSetup(), toRecovery(view.Last)
		if view.Contact != nil {
			out.Body.Contact = &recoveryContactBody{Email: view.Contact.Email, SetBy: view.Contact.SetBy, SetAt: toTimestamp(view.Contact.SetAt)}
		}
		return out, nil
	})
	register(r, operation{
		id: "saveRecoveryContact", method: http.MethodPut, path: recoveryPath + "/contact", summary: "Register or change the recovery contact",
		description: "The contact gets an email, and so do the former one and every admin when it changes. A recovery under way ends. " + signInChangeDescription,
		tag:         tagRecovery, scope: recoveryWrite, surface: surfaceWrite,
		errors: []errs.Definition{
			errcodes.RecoveryUnavailable, errcodes.ScopeNotHeld, errcodes.EmailUnavailable, errcodes.InvitationEmailOff, errcodes.MessagingDeliveryFailed,
			errs.Conflict, errs.NotFound,
		},
	}, func(ctx context.Context, in *saveRecoveryContactInput) (*recoveryContactOutput, error) {
		contact, err := r.uc.SaveRecoveryContact.Execute(ctx, command.SaveRecoveryContactInput{Actor: readActor(ctx), Email: in.Body.Email})
		if err != nil {
			return nil, err
		}
		return &recoveryContactOutput{Body: recoveryContactBody{Email: contact.Email, SetBy: contact.SetBy, SetAt: toTimestamp(contact.SetAt)}}, nil
	})
	register(r, operation{
		id: "deleteRecoveryContact", method: http.MethodDelete, path: recoveryPath + "/contact", summary: "Remove the recovery contact",
		description: "The contact and every admin get an email, and a recovery under way ends. " + signInChangeDescription,
		tag:         tagRecovery, scope: recoveryWrite, surface: surfaceWrite, status: http.StatusNoContent,
		errors: []errs.Definition{errcodes.RecoveryUnavailable, errcodes.ScopeNotHeld, errcodes.InvitationEmailOff, errs.NotFound},
	}, func(ctx context.Context, _ *struct{}) (*noContent, error) {
		return nil, r.uc.DeleteRecoveryContact.Execute(ctx, readActor(ctx))
	})
	register(r, operation{
		id: "cancelRecovery", method: http.MethodPost, path: recoveryPath + "/cancel", summary: "Cancel the recovery under way",
		description: "The link stops working and the contact is told. Whoever the platform told that the tenant lost its access was wrong: someone still gets in.",
		tag:         tagRecovery, scope: recoveryWrite, surface: surfaceWrite, status: http.StatusNoContent,
		errors: []errs.Definition{errs.NotFound},
	}, func(ctx context.Context, _ *struct{}) (*noContent, error) {
		return nil, r.uc.CancelRecovery.Execute(ctx, readActor(ctx))
	})
	register(r, operation{
		id: "getTenantRecovery", method: http.MethodGet, path: customerRecoveryPath, summary: "Read the recovery of a customer tenant",
		description: "Whether the tenant registered a contact, and the last recovery. The address of the contact is never answered.",
		tag:         tagRecovery, scope: recoverScope, surface: surfaceQuery,
		errors: []errs.Definition{errs.NotFound},
	}, func(ctx context.Context, in *customerRecoveryPathInput) (*customerRecoveryOutput, error) {
		view, err := r.uc.Recoveries.GetCustomerRecovery(ctx, parseID(in.TenantID))
		if err != nil {
			return nil, err
		}
		out := &customerRecoveryOutput{}
		out.Body.HasContact, out.Body.Recovery = view.HasContact, toRecovery(view.Last)
		return out, nil
	})
	register(r, operation{
		id: "startTenantRecovery", method: http.MethodPost, path: customerRecoveryPath, summary: "Start the recovery of a customer tenant that lost its admins",
		description: "Sends the link to the contact the tenant registered and warns every admin. " + recoveryRules +
			"Whoever accepts becomes the admin, registers a new second factor, and the access of the former admins is turned off. A tenant without a " +
			"contact answers 409 and has no other way in through the platform. " + invitationDescription,
		tag: tagRecovery, scope: recoverScope, surface: surfaceWrite, status: http.StatusCreated,
		errors: []errs.Definition{
			errcodes.NoRecoveryContact, errcodes.InvitationEmailOff, errcodes.MessagingDeliveryFailed, errs.Conflict, errs.NotFound,
		},
	}, func(ctx context.Context, in *customerRecoveryPathInput) (*recoveryOutput, error) {
		recovery, err := r.uc.StartRecovery.Execute(ctx, command.StartRecoveryInput{Actor: readActor(ctx), TenantID: parseID(in.TenantID)})
		if err != nil {
			return nil, err
		}
		return &recoveryOutput{Body: *toRecovery(&query.RecoveryView{Recovery: recovery, Status: recovery.ReadStatus(recovery.RequestedAt)})}, nil
	})
	register(r, operation{
		id: "acceptRecovery", method: http.MethodPost, path: signInPrefix + "recovery/accept", summary: "Accept the recovery of a tenant",
		description: "Makes the contact the tenant's admin with the password they chose, turns off the access of the former admins and uses the link up; a " +
			"password the policy refuses keeps the link. It signs nobody in: the sign-in asks for a new second factor. " + recoveryRules + signInDescription,
		tag: tagSignIn, surface: surfaceWrite, client: true, status: http.StatusNoContent,
		errors: []errs.Definition{
			errcodes.RecoveryExpired, errcodes.RecoveryWaiting, errcodes.PasswordPolicyViolation, errcodes.SignInLocked, errcodes.TenantUnavailable,
			errcodes.EmailUnavailable, errs.Conflict, errs.NotFound,
		},
	}, func(ctx context.Context, in *acceptRecoveryInput) (*noContent, error) {
		return nil, r.uc.AcceptRecovery.Execute(ctx, command.AcceptRecoveryInput{
			Client: readSignInClient(ctx), Token: in.Body.RecoveryToken, NewPassword: in.Body.NewPassword,
		})
	})
}

func toRecovery(v *query.RecoveryView) *recoveryBody {
	if v == nil {
		return nil
	}
	return &recoveryBody{
		ID: v.ID.String(), Status: string(v.Status), RequestedAt: toTimestamp(v.RequestedAt), UsableAt: toTimestamp(v.UsableAt), ExpiresAt: toTimestamp(v.ExpiresAt),
		CancelledAt: toOptionalTimestamp(v.CancelledAt), AcceptedAt: toOptionalTimestamp(v.AcceptedAt),
	}
}
