package httpapi

import (
	"context"
	"io"
	"net/http"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/errcodes"
)

const (
	brandingStepUp = "Asks a token with amr mfa from a person, when the tenant requires the second factor."
	logoCacheKept  = "private, max-age=31536000, immutable"
	logoCacheCheck = "private, no-cache"
	// logoPolicy keeps the PNG inert even when opened on its own.
	logoPolicy = "default-src 'none'"
)

type replaceLogoInput struct {
	Variant string `path:"variant" enum:"light,dark" doc:"light for a light background, dark for a dark one"`
	RawBody []byte `contentType:"image/png"`
}

type deleteLogoInput struct {
	Variant string `path:"variant" enum:"light,dark"`
}

type readLogoInput struct {
	Variant string `path:"variant" enum:"light,dark"`
	Version string `query:"v" doc:"The version of GET /v1/branding: the answer is cached for good only when it matches"`
}

type logoOutput struct {
	ContentType        string `header:"Content-Type"`
	ContentDisposition string `header:"Content-Disposition"`
	ContentPolicy      string `header:"Content-Security-Policy"`
	ContentTypeOptions string `header:"X-Content-Type-Options"`
	ETag               string `header:"ETag"`
	CacheControl       string `header:"Cache-Control"`
	Body               []byte
}

func (r registrar) registerBrandingLogo() {
	register(r, operation{
		id: "replaceBrandingLogo", method: http.MethodPut, path: "/v1/branding/logo/{variant}", summary: "Upload a logo of the tenant",
		description: "The body is the image itself: PNG, JPEG or WebP, told by its content and not by Content-Type; SVG is refused. " +
			"At most 512 KiB, from 32x32 to 1024x1024 pixels and 1 million pixels. Kagi decodes it and stores it again as PNG, " +
			"without metadata, in KAGI_BRANDING_BUCKET; the logo it replaces is removed. " + brandingStepUp,
		tag: tagLogin, scope: "kagi:branding:write", surface: surfaceWrite,
		requestMedia: []string{"image/png", "image/jpeg", "image/webp"},
		errors: []errs.Definition{
			errcodes.LogoUploadOff, errcodes.LogoTypeUnsupported, errcodes.LogoTooLarge, errcodes.LogoDimensionsInvalid,
			errcodes.MFARequired, errs.NotFound,
		},
	}, func(ctx context.Context, in *replaceLogoInput) (*brandingOutput, error) {
		branding, err := r.uc.ReplaceLogo.Execute(ctx, command.ReplaceLogoInput{
			Actor: readActor(ctx), Variant: domain.LogoVariant(in.Variant), Image: in.RawBody,
		})
		if err != nil {
			return nil, err
		}
		return &brandingOutput{Body: toBranding(branding, true)}, nil
	})
	register(r, operation{
		id: "deleteBrandingLogo", method: http.MethodDelete, path: "/v1/branding/logo/{variant}", summary: "Remove a logo of the tenant",
		description: "The console shows the name in its place. " + brandingStepUp,
		tag:         tagLogin, scope: "kagi:branding:write", surface: surfaceWrite, status: http.StatusNoContent,
		errors: []errs.Definition{errcodes.LogoUploadOff, errcodes.MFARequired, errs.NotFound},
	}, func(ctx context.Context, in *deleteLogoInput) (*struct{}, error) {
		return nil, r.uc.DeleteLogo.Execute(ctx, command.DeleteLogoInput{Actor: readActor(ctx), Variant: domain.LogoVariant(in.Variant)})
	})
	register(r, operation{
		id: "getBrandingLogo", method: http.MethodGet, path: "/v1/branding/logo/{variant}", summary: "Get a logo of the tenant",
		description: "The PNG Kagi stored. Any token of a usable tenant may read it, as GET /v1/branding; with the version in v " +
			"the answer is cached for a year.",
		tag: tagLogin, surface: surfaceQuery, responseMedia: domain.LogoContentType, errors: []errs.Definition{errs.NotFound},
	}, func(ctx context.Context, in *readLogoInput) (*logoOutput, error) {
		logo, body, err := r.uc.Logos.OpenLogo(ctx, domain.LogoVariant(in.Variant))
		if err != nil {
			return nil, err
		}
		defer func() { _ = body.Close() }()
		raw, err := io.ReadAll(body)
		if err != nil {
			return nil, err
		}
		cache := logoCacheCheck
		if in.Version == logo.Version {
			cache = logoCacheKept
		}
		return &logoOutput{
			ContentType: domain.LogoContentType, ContentDisposition: "inline", ContentPolicy: logoPolicy, ContentTypeOptions: "nosniff",
			ETag: `"` + logo.Version + `"`, CacheControl: cache, Body: raw,
		}, nil
	})
}
