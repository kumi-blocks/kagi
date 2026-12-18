package domain

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"os"
	"strings"
	"testing"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
)

func buildImage(width, height int) image.Image {
	img := image.NewNRGBA(image.Rect(0, 0, width, height))
	for y := range height {
		for x := range width {
			img.Set(x, y, color.NRGBA{R: uint8(x), G: uint8(y), B: 200, A: 255})
		}
	}
	return img
}

func encodePNG(t *testing.T, img image.Image) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func buildChunk(kind string, data []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(data)))
	out = append(out, kind...)
	out = append(out, data...)
	return binary.BigEndian.AppendUint32(out, crc32.ChecksumIEEE(append([]byte(kind), data...)))
}

// insertChunk puts a chunk right after IHDR, where a text or metadata chunk may sit.
func insertChunk(pngFile []byte, kind string, data []byte) []byte {
	const afterHeader = 8 + 25
	out := append([]byte{}, pngFile[:afterHeader]...)
	out = append(out, buildChunk(kind, data)...)
	return append(out, pngFile[afterHeader:]...)
}

func TestSanitizeLogoWritesAPNGOfItsOwnBytes(t *testing.T) {
	raw := encodePNG(t, buildImage(64, 40))
	logo, err := SanitizeLogo(LogoDark, raw)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(logo.PNG)
	if logo.Version != hex.EncodeToString(sum[:]) || logo.Key != "logo/dark-"+logo.Version+".png" || logo.Width != 64 || logo.Height != 40 {
		t.Fatalf("logo = %+v", logo.Logo)
	}
	decoded, err := png.Decode(bytes.NewReader(logo.PNG))
	if err != nil || decoded.Bounds().Dx() != 64 {
		t.Fatalf("the stored file is not the PNG: %v", err)
	}
	again, err := SanitizeLogo(LogoDark, raw)
	if err != nil || again.Key != logo.Key {
		t.Fatalf("the same upload has another key: %s, %v", again.Key, err)
	}
}

func TestSanitizeLogoTakesJPEGAndWebPByTheirContent(t *testing.T) {
	var jpg bytes.Buffer
	if err := jpeg.Encode(&jpg, buildImage(48, 48), nil); err != nil {
		t.Fatal(err)
	}
	webp, err := os.ReadFile("testdata/logo48.webp")
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{"jpeg": jpg.Bytes(), "webp": webp} {
		logo, err := SanitizeLogo(LogoLight, raw)
		if err != nil || !bytes.HasPrefix(logo.PNG, []byte("\x89PNG")) || logo.Width != 48 || logo.Height != 48 {
			t.Fatalf("%s: %+v, %v", name, logo.Logo, err)
		}
	}
}

func TestSanitizeLogoDropsWhatTheFileCarried(t *testing.T) {
	var jpg bytes.Buffer
	if err := jpeg.Encode(&jpg, buildImage(48, 48), nil); err != nil {
		t.Fatal(err)
	}
	exif := append([]byte("Exif\x00\x00"), []byte("GPSLatitude -23.5505 GPSLongitude -46.6333")...)
	segment := append([]byte{0xFF, 0xE1}, byte((len(exif)+2)>>8), byte(len(exif)+2))
	withExif := append(append(append([]byte{}, jpg.Bytes()[:2]...), append(segment, exif...)...), jpg.Bytes()[2:]...)

	withText := insertChunk(encodePNG(t, buildImage(48, 48)), "tEXt", []byte("Comment\x00<script>alert(1)</script>"))
	polyglot := append(encodePNG(t, buildImage(48, 48)), []byte("PK\x03\x04<html><script>alert(1)</script></html>")...)

	for name, raw := range map[string][]byte{"exif": withExif, "text chunk": withText, "polyglot": polyglot} {
		logo, err := SanitizeLogo(LogoLight, raw)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, left := range []string{"Exif", "GPS", "script", "PK\x03\x04", "tEXt"} {
			if bytes.Contains(logo.PNG, []byte(left)) {
				t.Errorf("%s: the stored PNG still has %q", name, left)
			}
		}
	}
}

func TestSanitizeLogoRefusesWhatIsNotARasterImage(t *testing.T) {
	svg := []byte(`<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64"><script>alert(1)</script></svg>`)
	gif := []byte("GIF89a\x40\x00\x40\x00\x00\x00\x00;")
	truncated := encodePNG(t, buildImage(48, 48))[:60]
	for name, raw := range map[string][]byte{"svg": svg, "svg with BOM": append([]byte("\xEF\xBB\xBF"), svg...), "gif": gif, "truncated": truncated, "empty": nil} {
		if _, err := SanitizeLogo(LogoLight, raw); !errs.HasCode(err, ErrLogoTypeUnsupported) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSanitizeLogoChecksTheSizeBeforeDecoding(t *testing.T) {
	bomb := encodePNG(t, buildImage(32, 32))
	binary.BigEndian.PutUint32(bomb[16:], 30000)
	binary.BigEndian.PutUint32(bomb[20:], 30000)
	copy(bomb[29:33], binary.BigEndian.AppendUint32(nil, crc32.ChecksumIEEE(bomb[12:29])))
	if _, err := SanitizeLogo(LogoLight, bomb); !errs.HasCode(err, ErrLogoDimensions) || !strings.Contains(err.Error(), "30000x30000") {
		t.Fatalf("decompression bomb = %v", err)
	}
	for name, img := range map[string]image.Image{"small": buildImage(16, 64), "wide": buildImage(1025, 40)} {
		if _, err := SanitizeLogo(LogoLight, encodePNG(t, img)); !errs.HasCode(err, ErrLogoDimensions) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := SanitizeLogo(LogoLight, make([]byte, MaxLogoBytes+1)); !errs.HasCode(err, ErrLogoTooLarge) {
		t.Fatalf("too large = %v", err)
	}
	if _, err := SanitizeLogo(LogoLight, encodePNG(t, buildImage(1000, 1000))); err != nil {
		t.Fatalf("1000x1000 = %v", err)
	}
}
