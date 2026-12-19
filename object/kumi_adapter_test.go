package object

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuiltInAdapterUsesTheEnginePasswordFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kagi_engine"), []byte("s3cret\n"), 0o440); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUMI_DB_PASSWORD_DIR", dir)
	t.Setenv("driverName", "postgres")
	t.Setenv("dataSourceName", "user=kagi_engine host=db.internal dbname=kagi search_path=casdoor")
	driver, dsn := getSameDbDataSource()
	if driver != "postgres" || !strings.HasSuffix(dsn, "password='s3cret'") {
		t.Fatalf("got %q %q, want the engine's DSN with the password of its file", driver, dsn)
	}
}
