package directory

import (
	"context"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/object"
)

// SaveLogo writes only the variant's column of the console app, so it never races the rest of the brand.
func (d *Directory) SaveLogo(_ context.Context, tenantID ids.UUID, variant domain.LogoVariant, logo *domain.Logo) error {
	console, err := d.findConsole(tenantID)
	if err != nil {
		return err
	}
	column := object.LogoObjectColumn
	if variant == domain.LogoDark {
		column = object.LogoDarkObjectColumn
	}
	_, err = object.UpdateApplicationBrandImage(console.GetId(), column, toBrandImage(logo))
	return err
}

func toLogo(image *object.BrandImage) *domain.Logo {
	if image == nil || image.Key == "" {
		return nil
	}
	return &domain.Logo{Key: image.Key, Version: image.SHA256, Width: image.Width, Height: image.Height}
}

func toBrandImage(logo *domain.Logo) *object.BrandImage {
	if logo == nil {
		return nil
	}
	return &object.BrandImage{Key: logo.Key, SHA256: logo.Version, Width: logo.Width, Height: logo.Height}
}
