package directory

import (
	"testing"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/object"
)

func TestTheLogoColumnsHoldTheObjectOfTheLogo(t *testing.T) {
	logo := &domain.Logo{Key: "logo/light-abc.png", Version: "abc", Width: 64, Height: 32}
	image := toBrandImage(logo)
	if *image != (object.BrandImage{Key: logo.Key, SHA256: "abc", Width: 64, Height: 32}) {
		t.Fatalf("column = %+v", image)
	}
	if back := toLogo(image); *back != *logo {
		t.Fatalf("read back = %+v", back)
	}
	if toBrandImage(nil) != nil || toLogo(nil) != nil || toLogo(&object.BrandImage{}) != nil {
		t.Fatal("no logo is a null column")
	}
}
