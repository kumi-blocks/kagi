package kumi

import (
	"os/exec"
	"strings"
	"testing"
)

func TestTheKumiBuildLeavesLdapAndRadiusOut(t *testing.T) {
	out, err := exec.Command("go", "list", "-tags", "kumi", "-deps", "github.com/kumi-blocks/kagi").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	for _, pkg := range strings.Fields(string(out)) {
		lower := strings.ToLower(pkg)
		if strings.Contains(lower, "ldap") || strings.Contains(lower, "radius") {
			t.Errorf("the kumi build links %s", pkg)
		}
	}
}

func TestTheBuildWithoutTheKumiTagFails(t *testing.T) {
	if out, err := exec.Command("go", "build", "-o", "/dev/null", "github.com/kumi-blocks/kagi").CombinedOutput(); err == nil {
		t.Fatalf("go build without -tags kumi succeeded:\n%s", out)
	}
}
