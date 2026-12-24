//go:build integration

package e2e

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// realService is a service of Kumi built from its repository, with what only it needs in env.
type realService struct {
	name, source, tags, main string
	audience                 string
	tenantsFile              string
	env                      []string
}

// startService builds the service, migrates its database and runs it on the broker and the tokens of the fork, and answers
// its address once it is ready.
func startService(t *testing.T, f startedFork, p realService) string {
	t.Helper()
	dir := t.TempDir()
	binary := filepath.Join(dir, p.name)
	build := exec.Command("go", "build", "-tags", p.tags, "-o", binary, p.main)
	build.Dir = p.source
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", p.name, err, out)
	}
	addr, admin := fmt.Sprintf("127.0.0.1:%d", freePort(t)), fmt.Sprintf("127.0.0.1:%d", freePort(t))
	base, brokers := "http://"+addr, strings.Join(f.broker.Seeds, ",")
	env := append(os.Environ(),
		"KAFKA_BROKERS="+brokers, "AUTH_REVOCATION_BROKERS="+brokers,
		"AUTH_JWKS_URL="+f.idp+"/.well-known/access-token-jwks", "AUTH_ISSUER="+f.idp, "AUTH_AUDIENCE="+p.audience, "AUTH_DPOP_ORIGINS="+base,
		"TENANCY_TENANT_ID="+f.platform.String(), "TENANCY_FEED=file", "TENANCY_FEED_FILE="+p.tenantsFile,
		"HTTP_ADDR="+addr, "ADMIN_ADDR="+admin, "OTEL_SDK_DISABLED=true", "DEPLOYMENT_ENV=local",
	)
	env = append(env, p.env...)
	migrate := exec.Command(binary, "migrate", "up")
	migrate.Env = env
	if out, err := migrate.CombinedOutput(); err != nil {
		t.Fatalf("migrate %s: %v\n%s", p.name, err, out)
	}
	logPath := filepath.Join(dir, p.name+".log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binary)
	cmd.Env, cmd.Stdout, cmd.Stderr = env, logFile, logFile
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = logFile.Close()
		if t.Failed() {
			out, _ := os.ReadFile(logPath)
			t.Logf("%s log:\n%s", p.name, tail(string(out), 6000))
		}
	})
	waitFor(t, p.name+" to be ready", func() error {
		resp, err := http.Get("http://" + admin + "/readyz")
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			return fmt.Errorf("%d %s", resp.StatusCode, body)
		}
		return nil
	})
	return base
}
