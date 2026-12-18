package domain

import (
	"strings"
	"testing"
	"time"
)

func TestPasswordResetLinkOpensTheConsolePageWithTheTokenInTheFragment(t *testing.T) {
	s := PasswordResetSettings{ConsoleURL: "https://console.kumi.test/"}
	if got := s.BuildLink("abc"); got != "https://console.kumi.test/reset-password#token=abc" {
		t.Fatalf("link = %q", got)
	}
}

func TestPasswordResetEmailHasTheLinkInTextAndEscapedInHTML(t *testing.T) {
	link := `https://console.kumi.test/reset-password#token=a&b"c`
	email := BuildPasswordResetEmail("ana@acme.test", link, 45*time.Minute)

	if email.To != "ana@acme.test" || email.Subject == "" || !strings.Contains(email.Text, link) || !strings.Contains(email.Text, "45 minutes") {
		t.Fatalf("email = %+v", email)
	}
	if strings.Contains(email.HTML, link) || !strings.Contains(email.HTML, `href="https://console.kumi.test/reset-password#token=a&amp;b&#34;c"`) {
		t.Fatalf("html = %s", email.HTML)
	}
}
