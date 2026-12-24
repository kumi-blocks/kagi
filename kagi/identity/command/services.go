package command

import (
	"context"
	"errors"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

type ReconcileServices struct{ d Deps }

func NewReconcileServices(d Deps) *ReconcileServices { return &ReconcileServices{d: d} }

// Execute makes the apps of the services of Kumi in the platform tenant follow the configuration (ADR 42 section 3): it
// creates or changes the app of a configured service, with the scopes whose callers name it, and disables the one of a
// service that left the configuration. When what proves a service changes, the tokens it already got stop too. It is the only writer of these apps and answers how many changed.
func (uc *ReconcileServices) Execute(ctx context.Context) (updated int, err error) {
	ctx, span := startSpan(ctx, "reconcile_services")
	defer func() { endSpan(span, err) }()

	ctx = uc.d.WithTenant(ctx, uc.d.Settings.PlatformTenantID)
	var problems []error
	for _, service := range domain.ListServices() {
		changed, err := uc.reconcile(ctx, service)
		if err != nil {
			problems = append(problems, err)
		} else if changed {
			updated++
		}
	}
	return updated, errors.Join(problems...)
}

func (uc *ReconcileServices) reconcile(ctx context.Context, service domain.Service) (bool, error) {
	platform := uc.d.Settings.PlatformTenantID
	jwksURI, configured := uc.d.Settings.Services[service.Name]
	current, err := uc.d.Directory.FindApp(ctx, platform, service.Name)
	missing := errs.HasCode(err, errs.NotFound)
	if err != nil && !missing {
		return false, err
	}
	scopes := uc.d.Catalog.ListServiceScopes(service.Name)
	// a service that acts only through the connections has no app here
	configured = configured && len(scopes) > 0
	next := domain.BuildServiceApp(platform, service, jwksURI, scopes)
	switch {
	case !configured && (missing || !current.Enabled):
		return false, nil
	case !configured:
		current.Enabled = false
		return true, uc.save(ctx, current, domain.ActionServiceDisabled, uc.d.Directory.UpdateApp, true)
	case missing:
		if next.ClientSecret, err = uc.d.generateSecret(); err != nil {
			return false, err
		}
		next.CreatedAt = uc.d.Clock.Now()
		return true, uc.save(ctx, next, domain.ActionServiceUpdated, uc.d.Directory.AddApp, false)
	}
	return uc.update(ctx, current, next)
}

// update leaves the app with a random secret nobody is told when the keys are not what proved it before.
func (uc *ReconcileServices) update(ctx context.Context, current, next domain.App) (bool, error) {
	if current.IsSameService(next) {
		return false, nil
	}
	if current.ClientJWKSURI == "" {
		var err error
		if next.ClientSecret, err = uc.d.generateSecret(); err != nil {
			return false, err
		}
	}
	return true, uc.save(ctx, next, domain.ActionServiceUpdated, uc.d.Directory.UpdateApp, current.ClientJWKSURI != next.ClientJWKSURI)
}

func (uc *ReconcileServices) save(ctx context.Context, app domain.App, action string, write func(context.Context, domain.App) error, revoke bool) error {
	c := change{actor: domain.BuildSystemActor(domain.SubjectKagi, domain.ChannelWorker), action: action, targetType: domain.TargetApp, targetID: app.AppID}
	return uc.d.finish(ctx, c, write(ctx, app), func(ctx context.Context) error {
		if err := uc.d.publishAppName(ctx, app); err != nil {
			return err
		}
		if !revoke {
			return nil
		}
		return uc.d.recordRevocation(ctx, app.TenantID, "", app.ClientID())
	})
}
