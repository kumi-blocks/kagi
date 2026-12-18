package query

import (
	"context"
	"io"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// Logos reads the tenant's logo files from the branding bucket; store is nil when the installation has none.
type Logos struct {
	directory domain.Directory
	store     domain.LogoStore
}

func NewLogos(directory domain.Directory, store domain.LogoStore) *Logos {
	return &Logos{directory: directory, store: store}
}

func (q *Logos) IsUploadOn() bool { return q != nil && q.store != nil }

// OpenLogo answers the logo of the variant and its PNG; a variant without one, or an installation without a branding
// bucket, answers NotFound.
func (q *Logos) OpenLogo(ctx context.Context, variant domain.LogoVariant) (logo domain.Logo, body io.ReadCloser, err error) {
	ctx, span := startSpan(ctx, "open_logo")
	defer func() { endSpan(span, err) }()

	tenantID, err := readTenantID(ctx)
	if err != nil {
		return domain.Logo{}, nil, err
	}
	if !q.IsUploadOn() {
		return domain.Logo{}, nil, errs.Newf(errs.NotFound, "the brand has no %s logo", variant)
	}
	branding, err := q.directory.FindBranding(ctx, tenantID)
	if err != nil {
		return domain.Logo{}, nil, err
	}
	stored := branding.FindLogo(variant)
	if stored == nil {
		return domain.Logo{}, nil, errs.Newf(errs.NotFound, "the brand has no %s logo", variant)
	}
	body, err = q.store.OpenLogo(ctx, tenantID, stored.Key)
	return *stored, body, err
}
