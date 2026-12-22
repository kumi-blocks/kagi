package httpapi

import (
	"context"
	"net/http"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/errcodes"
	"github.com/kumi-blocks/kagi/kagi/identity/query"
)

const (
	operatorsPath    = "/v1/operators"
	operatorsRead    = "kagi:operators:read"
	operatorsConfirm = "kagi:operators:confirm"
)

type operatorRequestBody struct {
	RequestID   string    `json:"request_id" format:"uuid" doc:"Changes when what it asks for does"`
	Profiles    []string  `json:"profiles" doc:"System profiles with an operator scope"`
	Scopes      []string  `json:"scopes" doc:"Operator scopes that come from elsewhere: given one by one or through a profile of the tenant"`
	RequestedBy []string  `json:"requested_by" doc:"Subjects of everyone who asked for a part of it; none of them confirms it"`
	RequestedAt time.Time `json:"requested_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type operatorBody struct {
	UserID         string               `json:"user_id" format:"uuid"`
	Username       string               `json:"username"`
	DisplayName    string               `json:"display_name,omitempty"`
	Email          string               `json:"email,omitempty"`
	Enabled        bool                 `json:"enabled"`
	MFAEnrolled    bool                 `json:"mfa_enrolled" doc:"Nobody confirms a person before they register their own second factor"`
	Status         string               `json:"status" enum:"confirmed,awaiting_confirmation,expired,unconfirmed" doc:"unconfirmed: something nobody confirmed or asked for; an operator who holds it asks by saving the person's access again"`
	Active         bool                 `json:"active" doc:"A part of the operator access is confirmed and in force"`
	ConfirmedBy    string               `json:"confirmed_by,omitempty" doc:"Subject of the operator who confirmed last, or configuration"`
	ConfirmedAt    *time.Time           `json:"confirmed_at,omitempty"`
	ConfirmedAlone bool                 `json:"confirmed_alone" doc:"Whoever gave the access also confirmed it, with KAGI_SECOND_OPERATOR=off"`
	MissingScopes  []string             `json:"missing_scopes" doc:"Operator scopes of the person that are not in force"`
	Request        *operatorRequestBody `json:"request,omitempty"`
}

type operatorListOutput struct {
	Body struct {
		SecondOperator string         `json:"second_operator" enum:"required,off" doc:"off: whoever asks for an invitation or for an operator confirms it alone"`
		Data           []operatorBody `json:"data"`
	}
}

type operatorRequestPath struct {
	RequestID string `path:"request_id" format:"uuid"`
}

func (r registrar) registerOperators() {
	register(r, operation{
		id: "listOperators", method: http.MethodGet, path: operatorsPath, summary: "List the operators of the installation",
		description: "Everyone of the platform tenant with a scope only an operator holds, whatever gave it, and the requests that wait for a second operator.",
		tag:         tagOperators, scope: operatorsRead, surface: surfaceQuery,
	}, func(ctx context.Context, _ *struct{}) (*operatorListOutput, error) {
		list, err := r.uc.Operators.ListOperators(ctx)
		if err != nil {
			return nil, err
		}
		out := &operatorListOutput{}
		out.Body.SecondOperator = "off"
		if list.SecondOperatorRequired {
			out.Body.SecondOperator = "required"
		}
		out.Body.Data = mapList(list.Operators, toOperator)
		return out, nil
	})
	register(r, operation{
		id: "confirmOperator", method: http.MethodPost, path: operatorsPath + "/requests/{request_id}/confirm",
		summary: "Confirm the operator access another operator asked for",
		description: "Until then the person has the profile or the scope and it gives nothing. Whoever asked, the person themselves and a request older than " +
			"24 hours are refused, and so is a person who has not registered their second factor. " + "It takes a caller who holds every scope the request asks for.",
		tag: tagOperators, scope: operatorsConfirm, surface: surfaceWrite,
		errors: []errs.Definition{errcodes.NotConfirmable, errcodes.OperatorNotReady, errcodes.ScopeNotHeld, errs.NotFound},
	}, func(ctx context.Context, in *operatorRequestPath) (*userOutput, error) {
		user, err := r.uc.ConfirmOperator.Execute(ctx, command.ConfirmOperatorInput{Actor: readActor(ctx), RequestID: parseID(in.RequestID)})
		if err != nil {
			return nil, err
		}
		view, err := r.uc.Queries.BuildUserView(ctx, user)
		if err != nil {
			return nil, err
		}
		return &userOutput{Body: toUser(view)}, nil
	})
}

func toOperator(v query.OperatorView) operatorBody {
	return operatorBody{
		UserID: v.User.ID.String(), Username: v.User.Username, DisplayName: v.User.DisplayName, Email: v.User.Email, Enabled: v.User.Enabled,
		MFAEnrolled: v.User.MFAEnrolled, Status: string(v.Status), Active: v.Confirmed, ConfirmedBy: v.ConfirmedBy,
		ConfirmedAt: toOptionalTimestamp(v.ConfirmedAt), ConfirmedAlone: v.Alone, MissingScopes: orEmpty(v.Missing), Request: toOperatorRequest(v.Request),
	}
}

func toOperatorRequest(request *domain.OperatorRequest) *operatorRequestBody {
	if request == nil {
		return nil
	}
	return &operatorRequestBody{
		RequestID: request.ID.String(), Profiles: orEmpty(request.Grant.Profiles), Scopes: orEmpty(request.Grant.Scopes), RequestedBy: orEmpty(request.RequestedBy),
		RequestedAt: toTimestamp(request.RequestedAt), ExpiresAt: toTimestamp(request.ExpiresAt),
	}
}
