// Package directory implements domain.Directory over the identity engine: it calls the functions of the object
// package directly and reads and writes its columns, with no translation layer in between (ADR 31 decision 3).
package directory

import (
	"context"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kumi"
	"github.com/kumi-blocks/kagi/object"
)

// The engine keeps organizations, applications, providers and certs under the "admin" owner; users under their
// organization.
const (
	adminOwner = "admin"
	lang       = "en"
)

type Directory struct {
	// certName is the cert every application signs with; the rotation worker keeps it on the newest key.
	certName string
}

var _ domain.Directory = (*Directory)(nil)

func NewDirectory(certName string) *Directory {
	return &Directory{certName: certName}
}

func buildID(name string) string { return adminOwner + "/" + name }

func (d *Directory) EnsureOrganization(_ context.Context, org domain.Organization) error {
	name := org.TenantID.String()
	existing, err := object.GetOrganization(buildID(name))
	if err != nil {
		return err
	}
	if existing != nil {
		applyOrganization(existing, org)
		_, err = object.UpdateOrganization(buildID(name), existing, true, lang)
		return err
	}
	created := &object.Organization{Owner: adminOwner, Name: name, CreatedTime: formatTime(time.Now()), PasswordType: "bcrypt"}
	applyOrganization(created, org)
	_, err = object.AddOrganization(created)
	return err
}

func (d *Directory) SetOrganizationEnabled(_ context.Context, tenantID ids.UUID, enabled bool) error {
	org, err := object.GetOrganization(buildID(tenantID.String()))
	if err != nil {
		return err
	}
	if org == nil {
		return errs.Newf(errs.NotFound, "organization %s not found", tenantID)
	}
	if org.DisableSignin == !enabled {
		return nil
	}
	org.DisableSignin = !enabled
	_, err = object.UpdateOrganization(buildID(org.Name), org, true, lang)
	return err
}

// applyOrganization sets the login policy of ADR-0031 §5: the second factor of a new organization, which the tenant
// may turn off later (ADR 32) unless it is locked, and the installation's password floor until the tenant saves its
// own policy (ADR 14 §4), which a later run keeps. A disabled organization signs nobody in and gets no token (kumi
// fork, ADR 06).
func applyOrganization(o *object.Organization, org domain.Organization) {
	o.DisplayName = org.DisplayName
	if kumi.ReadMinLength(o.PasswordOptions) == 0 {
		o.PasswordOptions = []string{kumi.BuildMinLengthOption(org.MinPasswordLength)}
	}
	o.DisableSignin = !org.Enabled
	if org.MFARequired && (len(o.MfaItems) == 0 || org.MFALocked) {
		o.MfaItems = buildMfaItems(domain.MFAPolicyRequired)
	}
}

func buildMfaItems(policy domain.MFAPolicy) []*object.MfaItem {
	rule := "Required"
	if policy == domain.MFAPolicyOptional {
		rule = "Optional"
	}
	return []*object.MfaItem{{Name: "app", Rule: rule}}
}

func (d *Directory) FindSystemSettings(_ context.Context, tenantID ids.UUID) (domain.SystemSettings, error) {
	org, err := d.findOrganization(tenantID)
	if err != nil {
		return domain.SystemSettings{}, err
	}
	zone := org.TimeZone
	if zone == "" {
		zone = domain.DefaultTimeZone
	}
	return domain.SystemSettings{TimeZone: zone}, nil
}

func (d *Directory) SaveSystemSettings(_ context.Context, tenantID ids.UUID, settings domain.SystemSettings) error {
	org, err := d.findOrganization(tenantID)
	if err != nil {
		return err
	}
	org.TimeZone = settings.TimeZone
	_, err = object.UpdateOrganization(buildID(org.Name), org, true, lang)
	return err
}

func (d *Directory) FindIPAllowlist(_ context.Context, tenantID ids.UUID) (domain.IPAllowlist, error) {
	org, err := d.findOrganization(tenantID)
	if err != nil {
		return nil, err
	}
	allowlist := domain.IPAllowlist{}
	for _, e := range org.IpAllowlist {
		if e != nil {
			allowlist = append(allowlist, domain.AllowlistEntry{CIDR: e.Cidr, Label: e.Label, Key: domain.AllowlistKey(e.Key)})
		}
	}
	return allowlist, nil
}

func (d *Directory) SaveIPAllowlist(_ context.Context, tenantID ids.UUID, allowlist domain.IPAllowlist) error {
	org, err := d.findOrganization(tenantID)
	if err != nil {
		return err
	}
	org.IpAllowlist = make([]*object.IpAllowlistEntry, 0, len(allowlist))
	for _, e := range allowlist {
		org.IpAllowlist = append(org.IpAllowlist, &object.IpAllowlistEntry{Cidr: e.CIDR, Label: e.Label, Key: string(e.Key)})
	}
	_, err = object.UpdateOrganization(buildID(org.Name), org, true, lang)
	return err
}

func (d *Directory) FindMFAPolicy(_ context.Context, tenantID ids.UUID) (domain.MFAPolicy, error) {
	org, err := d.findOrganization(tenantID)
	if err != nil {
		return "", err
	}
	if org.IsMfaRequired() {
		return domain.MFAPolicyRequired, nil
	}
	return domain.MFAPolicyOptional, nil
}

func (d *Directory) SaveMFAPolicy(_ context.Context, tenantID ids.UUID, policy domain.MFAPolicy) error {
	org, err := d.findOrganization(tenantID)
	if err != nil {
		return err
	}
	org.MfaItems = buildMfaItems(policy)
	_, err = object.UpdateOrganization(buildID(org.Name), org, true, lang)
	return err
}

func (d *Directory) FindSSOPolicy(_ context.Context, tenantID ids.UUID) (domain.SSOPolicy, error) {
	org, err := d.findOrganization(tenantID)
	if err != nil {
		return "", err
	}
	if org.SsoPolicy == string(domain.SSOPolicyRequired) {
		return domain.SSOPolicyRequired, nil
	}
	return domain.SSOPolicyOptional, nil
}

func (d *Directory) SaveSSOPolicy(_ context.Context, tenantID ids.UUID, policy domain.SSOPolicy) error {
	org, err := d.findOrganization(tenantID)
	if err != nil {
		return err
	}
	org.SsoPolicy = string(policy)
	_, err = object.UpdateOrganization(buildID(org.Name), org, true, lang)
	return err
}

func (d *Directory) FindSigningCert(_ context.Context, name string) (domain.SigningCert, error) {
	cert, err := object.GetCert(buildID(name))
	if err != nil {
		return domain.SigningCert{}, err
	}
	if cert == nil {
		return domain.SigningCert{}, errs.Newf(errs.NotFound, "cert %s not found", name)
	}
	return domain.SigningCert{Name: name, KeyReference: cert.KeyReference, PreviousKeyID: cert.PreviousKeyId}, nil
}

func (d *Directory) AddSigningCert(_ context.Context, cert domain.SigningCert) error {
	_, err := object.AddCert(&object.Cert{
		Owner: adminOwner, Name: cert.Name, CreatedTime: formatTime(time.Now()), DisplayName: "Kumi token signing",
		Scope: "JWT", Type: "x509", CryptoAlgorithm: "ES256", BitSize: 256, ExpireInYears: 20,
		KeyStorage: object.CertKeyStorageKumi, KeyReference: cert.KeyReference, PreviousKeyId: cert.PreviousKeyID,
	})
	return err
}

func (d *Directory) UpdateSigningCert(_ context.Context, cert domain.SigningCert) error {
	existing, err := object.GetCert(buildID(cert.Name))
	if err != nil {
		return err
	}
	if existing == nil {
		return errs.Newf(errs.NotFound, "cert %s not found", cert.Name)
	}
	existing.KeyReference, existing.PreviousKeyId = cert.KeyReference, cert.PreviousKeyID
	_, err = object.UpdateCert(existing.GetId(), existing)
	return err
}

func formatTime(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func parseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}
