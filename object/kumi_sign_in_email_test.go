package object

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/lib/pq"
	"github.com/lib/pq/pqerror"
)

func TestKumiSignInEmailIsTheNormalizedEmailOfATenantPersonOnly(t *testing.T) {
	cases := []struct {
		name string
		user User
		want string
	}{
		{"tenant person", User{Owner: "0b5e2f1a-6c1d-4a7e-9f00-2f6b8c3d4e5f", Type: "normal-user", Email: "  Ana@Acme.TEST "}, "ana@acme.test"},
		{"app", User{Owner: "0b5e2f1a-6c1d-4a7e-9f00-2f6b8c3d4e5f", Type: "application", Email: "app@acme.test"}, ""},
		{"built-in", User{Owner: "built-in", Type: "normal-user", Email: "admin@acme.test"}, ""},
		{"admin organization", User{Owner: "admin", Type: "normal-user", Email: "admin@acme.test"}, ""},
		{"no email", User{Owner: "0b5e2f1a-6c1d-4a7e-9f00-2f6b8c3d4e5f", Type: "normal-user", Email: "   "}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			stale := "stale@acme.test"
			user := c.user
			user.SignInEmail = &stale
			setSignInEmail(&user)
			got := ""
			if user.SignInEmail != nil {
				got = *user.SignInEmail
			}
			if got != c.want || (c.want == "" && user.SignInEmail != nil) {
				t.Fatalf("sign-in email = %v, want %q", user.SignInEmail, c.want)
			}
		})
	}
}

func TestKumiSignInEmailFollowsAnUpdateOfTheEmailOnly(t *testing.T) {
	person := func() *User {
		return &User{Owner: "0b5e2f1a-6c1d-4a7e-9f00-2f6b8c3d4e5f", Type: "normal-user", Email: "Ana@acme.test"}
	}

	user := person()
	columns := includeSignInEmail(user, []string{"password", "password_salt"})
	if slices.Contains(columns, "sign_in_email") || user.SignInEmail != nil {
		t.Fatalf("an update without the email leaves the sign-in email alone: %v", columns)
	}

	user = person()
	columns = includeSignInEmail(user, []string{"email", "email_verified"})
	if !slices.Equal(columns, []string{"email", "email_verified", "sign_in_email"}) || *user.SignInEmail != "ana@acme.test" {
		t.Fatalf("columns = %v", columns)
	}
	if again := includeSignInEmail(user, columns); len(again) != len(columns) {
		t.Fatalf("the column is added once: %v", again)
	}

	user = person()
	if columns = includeSignInEmail(user, nil); len(columns) != 0 || *user.SignInEmail != "ana@acme.test" {
		t.Fatalf("an update of every column sets the sign-in email: %v", columns)
	}
}

func TestKumiSignInEmailViolationIsTheTakenEmail(t *testing.T) {
	violation := &pq.Error{Code: pqerror.UniqueViolation, Constraint: signInEmailIndex, Message: "duplicate key"}
	if err := mapSignInEmailError(fmt.Errorf("insert: %w", violation)); !errors.Is(err, ErrSignInEmailTaken) {
		t.Fatalf("err = %v", err)
	}
	other := &pq.Error{Code: pqerror.UniqueViolation, Constraint: "user_pkey"}
	if err := mapSignInEmailError(other); errors.Is(err, ErrSignInEmailTaken) || err != other {
		t.Fatalf("another unique key keeps its error: %v", err)
	}
	plain := errors.New("connection refused")
	if err := mapSignInEmailError(plain); err != plain {
		t.Fatalf("err = %v", err)
	}
}

func TestKumiRunsOnlyOnPostgres(t *testing.T) {
	if err := checkDriverName("postgres"); err != nil {
		t.Fatal(err)
	}
	for _, driver := range []string{"mysql", "sqlite", "mssql", ""} {
		if err := checkDriverName(driver); err == nil {
			t.Fatalf("%q is refused", driver)
		}
	}
}
