package httpapi

import (
	"context"
	"net/http"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/page"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/errcodes"
	"github.com/kumi-blocks/kagi/kagi/identity/query"
)

const (
	invitationsScope      = "kagi:tenants:invite"
	invitationsPath       = "/v1/tenants/{tenant_id}/invitations"
	invitationEnd         = "It works only until a person enters the tenant, by password or by SSO: after that the answer is KAGI-0047, whatever becomes of that person. "
	invitationSecrecy     = "The link goes only in the email: no answer, audit entry or log has it. "
	invitationDescription = "The audit goes to the platform tenant and to the customer tenant."
)

type invitationPath struct {
	TenantID     string `path:"tenant_id" format:"uuid" doc:"Customer tenant"`
	InvitationID string `path:"invitation_id" format:"uuid"`
}

type listInvitationsInput struct {
	TenantID string `path:"tenant_id" format:"uuid" doc:"Customer tenant"`
	Limit    string `query:"limit" doc:"Page size, 1 to 200"`
	Cursor   string `query:"cursor" doc:"next_cursor of the previous page"`
}

type inviteFirstAdminInput struct {
	TenantID string `path:"tenant_id" format:"uuid" doc:"Customer tenant"`
	Body     struct {
		Username    string `json:"username" pattern:"^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,99}$"`
		DisplayName string `json:"display_name,omitempty" maxLength:"100"`
		Email       string `json:"email" format:"email" maxLength:"100" doc:"Where the link goes. Unique among the people of every tenant: the console signs in by it"`
	}
}

type invitationBody struct {
	ID          string     `json:"id" format:"uuid" doc:"Also the user id the person gets when they accept"`
	Username    string     `json:"username"`
	DisplayName string     `json:"display_name,omitempty" doc:"Left out once a person entered the tenant"`
	Email       string     `json:"email,omitempty" doc:"Left out once a person entered the tenant"`
	Status      string     `json:"status" enum:"awaiting_confirmation,pending,expired,accepted,cancelled,closed" doc:"awaiting_confirmation: another operator confirms the email before the link goes out. accepted: the person chose a password and may not have entered yet. closed: a person entered the tenant before the link was used"`
	RequestedBy string     `json:"requested_by" doc:"Subject of the operator who asked for the invitation, who cannot confirm it"`
	RequestedAt time.Time  `json:"requested_at"`
	SentBy      string     `json:"sent_by,omitempty" doc:"Subject of the operator who confirmed the invitation or sent the current link again; absent before the first link"`
	SentAt      *time.Time `json:"sent_at,omitempty"`
	ExpiresAt   time.Time  `json:"expires_at" doc:"When the current link stops working or, before there is one, when the request does"`
	AcceptedAt  *time.Time `json:"accepted_at,omitempty"`
	CancelledAt *time.Time `json:"cancelled_at,omitempty"`
}

type invitationOutput struct {
	Body invitationBody
}

type invitationListOutput struct {
	Body struct {
		Data      []invitationBody `json:"data"`
		Page      page.Info        `json:"page"`
		EnteredAt *time.Time       `json:"entered_at,omitempty" doc:"When a person first entered the tenant; from then on nobody is invited"`
	}
}

func (r registrar) registerInvitations() {
	register(r, operation{
		id: "inviteFirstAdmin", method: http.MethodPost, path: invitationsPath, summary: "Invite the first admin of a customer tenant",
		description: "Asks for the invitation; another operator confirms the email within 24 hours and only then the single-use link goes to it, " +
			"where the person chooses a password and becomes a tenant-admin. An installation with KAGI_SECOND_OPERATOR=off sends it at once. " + invitationSecrecy +
			"A tenant has one invitation: a new one cancels the former and removes the person who accepted it without entering. " +
			invitationEnd + invitationDescription,
		tag: tagTenants, scope: invitationsScope, surface: surfaceWrite, status: http.StatusCreated,
		errors: []errs.Definition{
			errcodes.EmailUnavailable, errcodes.TenantEntered, errcodes.InvitationEmailOff, errcodes.MessagingDeliveryFailed,
			errs.Conflict, errs.NotFound,
		},
	}, func(ctx context.Context, in *inviteFirstAdminInput) (*invitationOutput, error) {
		b := in.Body
		return toInvitationOutput(r.uc.InviteFirstAdmin.Execute(ctx, command.InviteFirstAdminInput{
			Actor: readActor(ctx), TenantID: parseID(in.TenantID), Username: b.Username, DisplayName: b.DisplayName, Email: b.Email,
		}))
	})
	register(r, operation{
		id: "listInvitations", method: http.MethodGet, path: invitationsPath, summary: "List the invitations of a customer tenant's first admin",
		description: "Newest first, and never the tenant's people. " + invitationDescription,
		tag:         tagTenants, scope: invitationsScope, surface: surfaceQuery,
		errors: []errs.Definition{errs.NotFound, errs.InvalidCursor},
	}, func(ctx context.Context, in *listInvitationsInput) (*invitationListOutput, error) {
		req, err := pageInput{Limit: in.Limit, Cursor: in.Cursor}.toRequest()
		if err != nil {
			return nil, err
		}
		result, err := r.uc.Invitations.ListInvitations(ctx, query.ListInvitationsInput{TenantID: parseID(in.TenantID), Page: req})
		if err != nil {
			return nil, err
		}
		out := &invitationListOutput{}
		out.Body.Data = mapList(result.Items, func(v query.InvitationView) invitationBody { return toInvitation(v.Invitation, v.Status) })
		out.Body.Page, out.Body.EnteredAt = result.Info(), toOptionalTimestamp(result.EnteredAt)
		return out, nil
	})
	register(r, operation{
		id: "confirmInvitation", method: http.MethodPost, path: invitationsPath + "/{invitation_id}/confirm",
		summary: "Confirm an invitation another operator asked for",
		description: "Sends the link. Whoever asked for it is refused, and so is a request older than 24 hours, which is asked again. " +
			invitationSecrecy + invitationEnd + invitationDescription,
		tag: tagTenants, scope: invitationsScope, surface: surfaceWrite,
		errors: []errs.Definition{
			errcodes.NotConfirmable, errcodes.InvitationClosed, errcodes.TenantEntered, errcodes.EmailUnavailable, errcodes.InvitationEmailOff,
			errcodes.MessagingDeliveryFailed, errs.Conflict, errs.NotFound,
		},
	}, func(ctx context.Context, in *invitationPath) (*invitationOutput, error) {
		return toInvitationOutput(r.uc.ConfirmInvitation.Execute(ctx, in.toAction(ctx)))
	})
	register(r, operation{
		id: "resendInvitation", method: http.MethodPost, path: invitationsPath + "/{invitation_id}/resend",
		summary:     "Send a new link of an invitation",
		description: "Only of a confirmed invitation nobody accepted; the previous link stops working and the expiry starts again. " + invitationSecrecy + invitationEnd + invitationDescription,
		tag:         tagTenants, scope: invitationsScope, surface: surfaceWrite,
		errors: []errs.Definition{
			errcodes.InvitationClosed, errcodes.NotConfirmable, errcodes.TenantEntered, errcodes.InvitationEmailOff, errcodes.MessagingDeliveryFailed, errs.NotFound,
		},
	}, func(ctx context.Context, in *invitationPath) (*invitationOutput, error) {
		return toInvitationOutput(r.uc.ResendInvitation.Execute(ctx, in.toAction(ctx)))
	})
	register(r, operation{
		id: "cancelInvitation", method: http.MethodPost, path: invitationsPath + "/{invitation_id}/cancel",
		summary:     "Cancel an invitation",
		description: "The link stops working, and the person who accepted it without entering is removed. " + invitationEnd + invitationDescription,
		tag:         tagTenants, scope: invitationsScope, surface: surfaceWrite,
		errors: []errs.Definition{errcodes.InvitationClosed, errcodes.TenantEntered, errs.NotFound},
	}, func(ctx context.Context, in *invitationPath) (*invitationOutput, error) {
		return toInvitationOutput(r.uc.CancelInvitation.Execute(ctx, in.toAction(ctx)))
	})
}

func (p invitationPath) toAction(ctx context.Context) command.InvitationActionInput {
	return command.InvitationActionInput{Actor: readActor(ctx), TenantID: parseID(p.TenantID), InvitationID: parseID(p.InvitationID)}
}

// toInvitationOutput reads the invitation a command just changed, which it does only while nobody entered the tenant.
func toInvitationOutput(invitation domain.Invitation, err error) (*invitationOutput, error) {
	if err != nil {
		return nil, err
	}
	return &invitationOutput{Body: toInvitation(invitation, invitation.ReadStatus(false, invitation.SentAt))}, nil
}

func toInvitation(i domain.Invitation, status domain.InvitationStatus) invitationBody {
	return invitationBody{
		ID: i.ID.String(), Username: i.Username, DisplayName: i.DisplayName, Email: i.Email, Status: string(status),
		RequestedBy: i.RequestedBy, RequestedAt: toTimestamp(i.RequestedAt), SentBy: i.SentBy, SentAt: toOptionalTimestamp(&i.SentAt), ExpiresAt: toTimestamp(i.ExpiresAt),
		AcceptedAt: toOptionalTimestamp(i.AcceptedAt), CancelledAt: toOptionalTimestamp(i.CancelledAt),
	}
}

func toOptionalTimestamp(t *time.Time) *time.Time {
	if t == nil || t.IsZero() {
		return nil
	}
	v := toTimestamp(*t)
	return &v
}
