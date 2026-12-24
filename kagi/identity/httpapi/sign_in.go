package httpapi

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"golang.org/x/time/rate"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/errcodes"
)

const (
	signInPrefix = "/v1/sign-in/"
	stepUpSignIn = "With step_up the flow proves Kagi's second factor, or enrols it, also in a tenant that turned it off and " +
		"for a person of the provider, so it never ends at done without it; no session the person has stands for it. "
	signInDescription = "Only the console's BFF calls it, with its client assertion; the browser's IP is the assertion's " +
		"client_ip, never X-Forwarded-For."
)

type clientKey struct{}

// clientAuthenticator lets only the console call /v1/sign-in: under the ceiling of calls of this replica and with a
// valid assertion, whose browser IP and user agent the handlers read.
type clientAuthenticator struct {
	verifier domain.ConsoleClientVerifier
	limiter  *rate.Limiter
	logger   *slog.Logger
}

func newClientAuthenticator(verifier domain.ConsoleClientVerifier, perSecond float64, logger *slog.Logger) clientAuthenticator {
	limit := rate.Limit(perSecond)
	if perSecond <= 0 {
		limit = rate.Inf
	}
	return clientAuthenticator{verifier: verifier, limiter: rate.NewLimiter(limit, max(int(perSecond), 1)), logger: logger}
}

func (a clientAuthenticator) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.verifier == nil {
			writeProblem(w, r, a.logger, errs.Newf(errs.NotFound, "route %s %s does not exist", r.Method, r.URL.Path))
			return
		}
		if !a.limiter.Allow() {
			writeProblem(w, r, a.logger, errs.New(errs.QuotaExceeded, "the console calls the sign-in too often"))
			return
		}
		client, err := a.verifier.VerifyConsoleAssertion(r.Context(), r.Header.Get(ClientHeader))
		if err != nil {
			a.logger.InfoContext(r.Context(), "console client assertion refused", "error", err)
			kerr, ok := errs.As(err)
			if !ok {
				kerr = errs.New(errs.Unauthenticated, "")
			}
			writeProblem(w, r, a.logger, kerr)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), clientKey{}, client)))
	})
}

func readSignInClient(ctx context.Context) domain.SignInClient {
	client, _ := ctx.Value(clientKey{}).(domain.SignInClient)
	return client
}

type discoverSignInInput struct {
	Body struct {
		Email string `json:"email" format:"email" maxLength:"100"`
	}
}

type signInProviderBody struct {
	ID          string `json:"id"`
	DisplayName string `json:"display_name"`
}

type discoverSignInOutput struct {
	Body struct {
		Password      bool                `json:"password" doc:"Always true for now"`
		SSO           *signInProviderBody `json:"sso" required:"false" doc:"The provider of the email's verified domain, decided by the domain and never by the person; null without one"`
		Passkey       bool                `json:"passkey"`
		PasswordReset bool                `json:"password_reset" doc:"The installation sends reset links: the console shows \"Forgot password\""`
	}
}

type requestPasswordResetInput struct {
	Body struct {
		Email string `json:"email" format:"email" maxLength:"100"`
	}
}

type confirmPasswordResetInput struct {
	Body struct {
		ResetToken  string `json:"reset_token" minLength:"1" maxLength:"100" doc:"The token of the reset link"`
		NewPassword string `json:"new_password" minLength:"1" maxLength:"200"`
	}
}

type acceptInvitationInput struct {
	Body struct {
		InvitationToken string `json:"invitation_token" minLength:"1" maxLength:"100" doc:"The token of the invitation's link"`
		NewPassword     string `json:"new_password" minLength:"1" maxLength:"200"`
	}
}

type signInWithPasswordInput struct {
	Body struct {
		Email         string `json:"email" format:"email" maxLength:"100"`
		Password      string `json:"password" minLength:"1" maxLength:"200"`
		CodeChallenge string `json:"code_challenge" pattern:"^[A-Za-z0-9_-]{43}$" doc:"S256 PKCE challenge of the BFF, which the code is bound to"`
		Nonce         string `json:"nonce" minLength:"1" maxLength:"255" doc:"Nonce of the id token"`
		DPoPJkt       string `json:"dpop_jkt" pattern:"^[A-Za-z0-9_-]{43}$" doc:"RFC 7638 thumbprint of the console's DPoP key: only a proof of that key redeems the code (RFC 9449 section 10)"`
		StepUp        bool   `json:"step_up,omitempty" doc:"True when the sign-in answers a product's insufficient_user_authentication challenge with max_age (RFC 9470): asks the second factor whatever the tenant's policy, and the token's auth_time is its moment"`
	}
}

type startSsoSignInInput struct {
	Body struct {
		Email         string `json:"email" format:"email" maxLength:"100" doc:"The email the person typed; its verified domain picks the provider, never the caller"`
		CodeChallenge string `json:"code_challenge" pattern:"^[A-Za-z0-9_-]{43}$" doc:"S256 PKCE challenge of the BFF, which the code is bound to"`
		Nonce         string `json:"nonce" minLength:"1" maxLength:"255" doc:"Nonce of the id token"`
		DPoPJkt       string `json:"dpop_jkt" pattern:"^[A-Za-z0-9_-]{43}$" doc:"RFC 7638 thumbprint of the console's DPoP key: only a proof of that key redeems the code"`
		StepUp        bool   `json:"step_up,omitempty" doc:"True when the sign-in answers a product's insufficient_user_authentication challenge with max_age (RFC 9470): asks the second factor whatever the tenant's policy, and the token's auth_time is its moment"`
	}
}

type startSsoSignInOutput struct {
	CacheControl string `header:"Cache-Control"`
	Body         struct {
		AuthorizeURL string `json:"authorize_url" doc:"The provider's authorization request, with Kagi's state, nonce and S256 PKCE challenge and the email as login_hint; send the browser there"`
		FlowToken    string `json:"flow_token" doc:"Token of the flow, for the finish; valid 5 minutes. It never leaves the BFF"`
		State        string `json:"state" doc:"The state of the request, which the BFF compares with the one the provider sends back before it calls the finish"`
	}
}

type finishSsoSignInInput struct {
	Body struct {
		FlowToken string `json:"flow_token" minLength:"1" maxLength:"100"`
		State     string `json:"state" minLength:"1" maxLength:"100" doc:"The state the provider sent back; taken once"`
		Code      string `json:"code,omitempty" maxLength:"2048" doc:"The provider's authorization code; absent with error"`
		Error     string `json:"error,omitempty" maxLength:"100" doc:"The provider's error, for the audit; the answer is sign_in_failed"`
	}
}

type signInStepBody struct {
	Next      string   `json:"next" enum:"mfa,mfa_setup,password_change,done" doc:"The step the flow goes to; done when the tenant turned the second factor off"`
	FlowToken string   `json:"flow_token,omitempty" doc:"Token of the flow, for the next steps; valid 5 minutes from the password. It never leaves the BFF. Absent with done"`
	Methods   []string `json:"methods" doc:"Second factors the person may use or enrol"`
	Code      string   `json:"code,omitempty" doc:"With done: the authorization code, for the token endpoint with the PKCE verifier"`
	ClientID  string   `json:"client_id,omitempty" doc:"With done: the client the code was issued to, the console of the person's tenant"`
}

type signInStepOutput struct {
	CacheControl string `header:"Cache-Control"`
	Body         signInStepBody
}

type changeSignInPasswordInput struct {
	Body struct {
		FlowToken   string `json:"flow_token" minLength:"1" maxLength:"100"`
		NewPassword string `json:"new_password" minLength:"1" maxLength:"200"`
	}
}

type startMfaSetupInput struct {
	Body struct {
		FlowToken string `json:"flow_token" minLength:"1" maxLength:"100"`
		Type      string `json:"type" enum:"app"`
	}
}

type startMfaSetupOutput struct {
	CacheControl string `header:"Cache-Control"`
	Body         struct {
		Secret     string `json:"secret" doc:"TOTP secret, shown once; Kagi keeps its own copy for the confirmation"`
		OtpauthURL string `json:"otpauth_url" doc:"otpauth:// URL of the secret, for the QR code"`
	}
}

type confirmMfaSetupInput struct {
	Body struct {
		FlowToken string `json:"flow_token" minLength:"1" maxLength:"100"`
		Passcode  string `json:"passcode" pattern:"^[0-9]{6}$"`
	}
}

type verifySignInMfaInput struct {
	Body struct {
		FlowToken    string `json:"flow_token" minLength:"1" maxLength:"100"`
		Passcode     string `json:"passcode,omitempty" pattern:"^[0-9]{6}$" doc:"TOTP passcode; or recovery_code"`
		RecoveryCode string `json:"recovery_code,omitempty" maxLength:"100" doc:"A recovery code, used up; or passcode"`
	}
}

type signInCodeBody struct {
	Code          string   `json:"code" doc:"One-time authorization code of client_id, valid 60 seconds; exchange it at /api/login/oauth/access_token with grant_type authorization_code, the PKCE verifier, client_id's private_key_jwt assertion and a DPoP proof of the key of dpop_jkt"`
	ClientID      string   `json:"client_id" doc:"The tenant's console, <tenant_id>.console"`
	RecoveryCodes []string `json:"recovery_codes,omitempty" doc:"Only at the enrolment, once"`
}

type signInCodeOutput struct {
	CacheControl string `header:"Cache-Control"`
	Body         signInCodeBody
}

func (r registrar) registerSignIn() {
	register(r, operation{
		id: "discoverSignIn", method: http.MethodPost, path: signInPrefix + "discover", summary: "Say how an email signs in",
		description: "The same answer for every email, known or not; it never tells the tenant. " + signInDescription,
		tag:         tagSignIn, surface: surfaceQuery, client: true,
		errors: []errs.Definition{errcodes.SignInLocked, errs.NotFound},
	}, func(ctx context.Context, in *discoverSignInInput) (*discoverSignInOutput, error) {
		options, err := r.uc.DiscoverSignIn.Execute(ctx, command.DiscoverSignInInput{Client: readSignInClient(ctx), Email: in.Body.Email})
		if err != nil {
			return nil, err
		}
		out := &discoverSignInOutput{}
		out.Body.Password, out.Body.Passkey, out.Body.PasswordReset = options.Password, options.Passkey, options.PasswordReset
		if options.SSO != nil {
			out.Body.SSO = &signInProviderBody{ID: options.SSO.Name, DisplayName: options.SSO.DisplayName}
		}
		return out, nil
	})
	register(r, operation{
		id: "requestPasswordReset", method: http.MethodPost, path: signInPrefix + "password-reset", summary: "Ask for a password reset link",
		description: "Always 202, for a known email or not: the installation's email provider sends the link to the one active person with " +
			"the email when the tenant's recovery is on. The link opens the console's /reset-password and works once. " + signInDescription,
		tag: tagSignIn, surface: surfaceWrite, client: true, status: http.StatusAccepted,
		errors: []errs.Definition{errcodes.SignInLocked, errs.NotFound},
	}, func(ctx context.Context, in *requestPasswordResetInput) (*noContent, error) {
		return nil, r.uc.RequestPasswordReset.Execute(ctx, command.RequestPasswordResetInput{Client: readSignInClient(ctx), Email: in.Body.Email})
	})
	register(r, operation{
		id: "confirmPasswordReset", method: http.MethodPost, path: signInPrefix + "password-reset/confirm", summary: "Set a new password with a reset link",
		description: "Uses the link up and ends the person's tokens; a password the policy refuses keeps the link. " + signInDescription,
		tag:         tagSignIn, surface: surfaceWrite, client: true, status: http.StatusNoContent,
		errors: []errs.Definition{errcodes.ResetLinkExpired, errcodes.PasswordPolicyViolation, errcodes.SignInLocked, errs.NotFound},
	}, func(ctx context.Context, in *confirmPasswordResetInput) (*noContent, error) {
		return nil, r.uc.ConfirmPasswordReset.Execute(ctx, command.ConfirmPasswordResetInput{
			Client: readSignInClient(ctx), Token: in.Body.ResetToken, NewPassword: in.Body.NewPassword,
		})
	})
	register(r, operation{
		id: "acceptInvitation", method: http.MethodPost, path: signInPrefix + "invitation/accept", summary: "Accept the invitation of a tenant's first admin",
		description: "Creates the tenant-admin of the link with the password they chose and uses the link up; a password the policy refuses keeps the " +
			"link. It signs nobody in: the console sends the person to the sign-in, second factor included. " + signInDescription,
		tag: tagSignIn, surface: surfaceWrite, client: true, status: http.StatusNoContent,
		errors: []errs.Definition{
			errcodes.InvitationExpired, errcodes.PasswordPolicyViolation, errcodes.SignInLocked, errcodes.TenantUnavailable, errcodes.EmailUnavailable,
			errs.Conflict, errs.NotFound,
		},
	}, func(ctx context.Context, in *acceptInvitationInput) (*noContent, error) {
		return nil, r.uc.AcceptInvitation.Execute(ctx, command.AcceptInvitationInput{
			Client: readSignInClient(ctx), Token: in.Body.InvitationToken, NewPassword: in.Body.NewPassword,
		})
	})
	register(r, operation{
		id: "signInWithPassword", method: http.MethodPost, path: signInPrefix + "password", summary: "Sign in with the email and the password",
		description: "Kagi finds the tenant by the email. A wrong password and an unknown email answer the same sign_in_failed; an expired " +
			"temporary password and an unavailable tenant are told only after the right password. " + stepUpSignIn + signInDescription,
		tag: tagSignIn, surface: surfaceWrite, client: true,
		errors: []errs.Definition{errcodes.SignInFailed, errcodes.SignInLocked, errcodes.TemporaryPasswordExpiry, errcodes.TenantUnavailable, errcodes.IPNotAllowed, errs.NotFound},
	}, func(ctx context.Context, in *signInWithPasswordInput) (*signInStepOutput, error) {
		b := in.Body
		step, err := r.uc.SignInWithPassword.Execute(ctx, command.SignInWithPasswordInput{
			Client: readSignInClient(ctx), Email: b.Email, Password: b.Password, CodeChallenge: b.CodeChallenge, Nonce: b.Nonce, DPoPJkt: b.DPoPJkt,
			StepUp: b.StepUp,
		})
		if err != nil {
			return nil, err
		}
		return toSignInStep(step), nil
	})
	register(r, operation{
		id: "changeSignInPassword", method: http.MethodPost, path: signInPrefix + "password-change", summary: "Change the temporary or expired password",
		description: "Only when the flow is at password_change, before the second factor. " + signInDescription,
		tag:         tagSignIn, surface: surfaceWrite, client: true,
		errors: []errs.Definition{errcodes.FlowExpired, errcodes.PasswordPolicyViolation, errs.NotFound},
	}, func(ctx context.Context, in *changeSignInPasswordInput) (*signInStepOutput, error) {
		step, err := r.uc.ChangeSignInPassword.Execute(ctx, command.ChangeSignInPasswordInput{
			Client: readSignInClient(ctx), FlowToken: in.Body.FlowToken, NewPassword: in.Body.NewPassword,
		})
		if err != nil {
			return nil, err
		}
		return toSignInStep(step), nil
	})
	register(r, operation{
		id: "startMfaSetup", method: http.MethodPost, path: signInPrefix + "mfa/setup", summary: "Start the enrolment of the second factor",
		description: "Only when the flow is at mfa_setup; a new call replaces the secret. " + signInDescription,
		tag:         tagSignIn, surface: surfaceWrite, client: true,
		errors: []errs.Definition{errcodes.FlowExpired, errs.NotFound},
	}, func(ctx context.Context, in *startMfaSetupInput) (*startMfaSetupOutput, error) {
		setup, err := r.uc.StartMfaSetup.Execute(ctx, command.StartMfaSetupInput{Client: readSignInClient(ctx), FlowToken: in.Body.FlowToken, Type: in.Body.Type})
		if err != nil {
			return nil, err
		}
		out := &startMfaSetupOutput{CacheControl: cacheNoStore}
		out.Body.Secret, out.Body.OtpauthURL = setup.Secret, setup.OtpauthURL
		return out, nil
	})
	register(r, operation{
		id: "confirmMfaSetup", method: http.MethodPost, path: signInPrefix + "mfa/confirm", summary: "Confirm the second factor and end the sign-in",
		description: "Enrols the secret Kagi kept once the passcode proves it; answers the recovery codes once and the code. " + signInDescription,
		tag:         tagSignIn, surface: surfaceWrite, client: true,
		errors: []errs.Definition{errcodes.FlowExpired, errcodes.MfaFailed, errcodes.MfaCodeUsed, errcodes.SignInLocked, errs.NotFound},
	}, func(ctx context.Context, in *confirmMfaSetupInput) (*signInCodeOutput, error) {
		result, err := r.uc.ConfirmMfaSetup.Execute(ctx, command.ConfirmMfaSetupInput{
			Client: readSignInClient(ctx), FlowToken: in.Body.FlowToken, Passcode: in.Body.Passcode,
		})
		if err != nil {
			return nil, err
		}
		return toSignInCode(result), nil
	})
	register(r, operation{
		id: "verifySignInMfa", method: http.MethodPost, path: signInPrefix + "mfa/verify", summary: "Verify the second factor and end the sign-in",
		description: "A TOTP passcode or a recovery code; five wrong codes end the flow. " + signInDescription,
		tag:         tagSignIn, surface: surfaceWrite, client: true,
		errors: []errs.Definition{errcodes.FlowExpired, errcodes.MfaFailed, errcodes.MfaCodeUsed, errcodes.SignInLocked, errs.NotFound},
	}, func(ctx context.Context, in *verifySignInMfaInput) (*signInCodeOutput, error) {
		result, err := r.uc.VerifySignInMfa.Execute(ctx, command.VerifySignInMfaInput{
			Client: readSignInClient(ctx), FlowToken: in.Body.FlowToken, Passcode: in.Body.Passcode, RecoveryCode: in.Body.RecoveryCode,
		})
		if err != nil {
			return nil, err
		}
		return toSignInCode(result), nil
	})
}

func (r registrar) registerSsoSignIn() {
	register(r, operation{
		id: "startSsoSignIn", method: http.MethodPost, path: signInPrefix + "sso/start", summary: "Start a sign-in through the tenant's identity provider",
		description: "Kagi finds the provider of the email's verified domain again and opens a flow at sso; a domain without SSO answers " +
			"sso_unavailable, the same for every email. The provider sends the browser back to the console's /bff/sso/callback. " +
			"Counts in the discover limit of the IP. " + stepUpSignIn + signInDescription,
		tag: tagSignIn, surface: surfaceWrite, client: true,
		errors: []errs.Definition{errcodes.SSOUnavailable, errcodes.SignInLocked, errs.NotFound},
	}, func(ctx context.Context, in *startSsoSignInInput) (*startSsoSignInOutput, error) {
		b := in.Body
		start, err := r.uc.StartSsoSignIn.Execute(ctx, command.StartSsoSignInInput{
			Client: readSignInClient(ctx), Email: b.Email, CodeChallenge: b.CodeChallenge, Nonce: b.Nonce, DPoPJkt: b.DPoPJkt, StepUp: b.StepUp,
		})
		if err != nil {
			return nil, err
		}
		out := &startSsoSignInOutput{CacheControl: cacheNoStore}
		out.Body.AuthorizeURL, out.Body.FlowToken, out.Body.State = start.AuthorizeURL, start.FlowToken, start.State
		return out, nil
	})
	register(r, operation{
		id: "finishSsoSignIn", method: http.MethodPost, path: signInPrefix + "sso/finish", summary: "Finish a sign-in through the tenant's identity provider",
		description: "Takes the state once, redeems the code at the provider and checks its id token, then finds the person: by the " +
			"subject linked before or, the first time, by an email the provider confirms in a verified domain of the tenant. Only people " +
			"who already exist sign in. Then the tenant's allowlist with this call's IP and the second factor of the tenant's policy, or of " +
			"the start's step_up, as after the password: next mfa, mfa_setup or done with the code. A refusal of the provider or of the person is sign_in_failed. " +
			signInDescription,
		tag: tagSignIn, surface: surfaceWrite, client: true,
		errors: []errs.Definition{errcodes.SignInFailed, errcodes.FlowExpired, errcodes.SignInLocked, errcodes.TenantUnavailable, errcodes.IPNotAllowed, errs.NotFound},
	}, func(ctx context.Context, in *finishSsoSignInInput) (*signInStepOutput, error) {
		b := in.Body
		step, err := r.uc.FinishSsoSignIn.Execute(ctx, command.FinishSsoSignInInput{
			Client: readSignInClient(ctx), FlowToken: b.FlowToken, State: b.State, Code: b.Code, Error: b.Error,
		})
		if err != nil {
			return nil, err
		}
		return toSignInStep(step), nil
	})
}

func toSignInStep(step command.SignInStep) *signInStepOutput {
	return &signInStepOutput{CacheControl: cacheNoStore, Body: signInStepBody{
		Next: string(step.Next), FlowToken: step.FlowToken, Methods: step.Methods, Code: step.Code.Code, ClientID: step.Code.ClientID,
	}}
}

func toSignInCode(result command.SignInResult) *signInCodeOutput {
	return &signInCodeOutput{CacheControl: cacheNoStore, Body: signInCodeBody{
		Code: result.Code.Code, ClientID: result.Code.ClientID, RecoveryCodes: result.RecoveryCodes,
	}}
}
