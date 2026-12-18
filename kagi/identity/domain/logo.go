package domain

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"io"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"golang.org/x/image/webp"
)

type LogoVariant string

const (
	LogoLight LogoVariant = "light"
	LogoDark  LogoVariant = "dark"
)

// The limits of a logo upload (ADR 33 section 4.3). MaxLogoPixels is checked before the image is decoded, so a small
// file that claims a huge canvas is refused before it takes memory.
const (
	MaxLogoBytes    = 512 << 10
	MinLogoSide     = 32
	MaxLogoSide     = 1024
	MaxLogoPixels   = 1_000_000
	LogoContentType = "image/png"
	// LogoPrefix holds every logo file of a tenant, under the tenant's own prefix.
	LogoPrefix = "logo/"
)

// Logo is one logo of the tenant in the branding bucket: its key under the tenant's prefix, its version, which is the
// sha256 of the stored PNG, and its size in pixels.
type Logo struct {
	Key     string
	Version string
	Width   int
	Height  int
}

// SanitizedLogo is an upload decoded and written again as PNG, which drops EXIF, colour profiles, extra chunks and
// whatever else the file carried.
type SanitizedLogo struct {
	Logo
	PNG []byte
}

type imageFormat struct {
	signature    func([]byte) bool
	decodeConfig func(io.Reader) (image.Config, error)
	decode       func(io.Reader) (image.Image, error)
}

var logoFormats = []imageFormat{
	{signature: func(b []byte) bool { return bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")) }, decodeConfig: png.DecodeConfig, decode: png.Decode},
	{signature: func(b []byte) bool { return bytes.HasPrefix(b, []byte{0xFF, 0xD8, 0xFF}) }, decodeConfig: jpeg.DecodeConfig, decode: jpeg.Decode},
	{
		signature:    func(b []byte) bool { return len(b) >= 12 && string(b[:4]) == "RIFF" && string(b[8:12]) == "WEBP" },
		decodeConfig: webp.DecodeConfig, decode: webp.Decode,
	},
}

func BuildLogoKey(variant LogoVariant, version string) string {
	return LogoPrefix + string(variant) + "-" + version + ".png"
}

// SanitizeLogo takes a PNG, JPEG or WebP by its signature, whatever the Content-Type says, checks its size before
// decoding it and writes it again as PNG (ADR 33 section 4.3). SVG and every other format are refused.
func SanitizeLogo(variant LogoVariant, raw []byte) (SanitizedLogo, error) {
	if len(raw) > MaxLogoBytes {
		return SanitizedLogo{}, errs.Newf(ErrLogoTooLarge, "the logo has %d bytes, more than %d", len(raw), MaxLogoBytes)
	}
	format, ok := findLogoFormat(raw)
	if !ok {
		return SanitizedLogo{}, errs.New(ErrLogoTypeUnsupported, "the file is not a PNG, JPEG or WebP image")
	}
	cfg, err := format.decodeConfig(bytes.NewReader(raw))
	if err != nil {
		return SanitizedLogo{}, errs.New(ErrLogoTypeUnsupported, "the image cannot be read")
	}
	if err = checkLogoSize(cfg.Width, cfg.Height); err != nil {
		return SanitizedLogo{}, err
	}
	img, err := format.decode(bytes.NewReader(raw))
	if err != nil {
		return SanitizedLogo{}, errs.New(ErrLogoTypeUnsupported, "the image cannot be read")
	}
	bounds := img.Bounds()
	if err = checkLogoSize(bounds.Dx(), bounds.Dy()); err != nil {
		return SanitizedLogo{}, err
	}
	var out bytes.Buffer
	if err = (&png.Encoder{CompressionLevel: png.BestCompression}).Encode(&out, img); err != nil {
		return SanitizedLogo{}, fmt.Errorf("encode the logo: %w", err)
	}
	sum := sha256.Sum256(out.Bytes())
	version := hex.EncodeToString(sum[:])
	return SanitizedLogo{
		Logo: Logo{Key: BuildLogoKey(variant, version), Version: version, Width: bounds.Dx(), Height: bounds.Dy()},
		PNG:  out.Bytes(),
	}, nil
}

func findLogoFormat(raw []byte) (imageFormat, bool) {
	for _, f := range logoFormats {
		if f.signature(raw) {
			return f, true
		}
	}
	return imageFormat{}, false
}

func checkLogoSize(width, height int) error {
	if width < MinLogoSide || height < MinLogoSide || width > MaxLogoSide || height > MaxLogoSide || width*height > MaxLogoPixels {
		return errs.Newf(ErrLogoDimensions, "the logo is %dx%d pixels; it must be from %dx%d to %dx%d, at most %d pixels",
			width, height, MinLogoSide, MinLogoSide, MaxLogoSide, MaxLogoSide, MaxLogoPixels)
	}
	return nil
}
