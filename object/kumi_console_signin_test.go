package object

import "testing"

func TestKumiCodeIsRedeemedOnlyWithTheKeyItWasAskedWith(t *testing.T) {
	cases := []struct {
		name    string
		bound   string
		proved  string
		refused bool
	}{
		{"same key", "jkt-a", "jkt-a", false},
		{"another key", "jkt-a", "jkt-b", true},
		{"no proof", "jkt-a", "", true},
		{"a code of no key", "", "jkt-b", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			refusal := checkKumiCodeKey(&Token{CodeDPoPJkt: c.bound}, c.proved)
			if (refusal != nil) != c.refused {
				t.Fatalf("refusal = %v, want refused %v", refusal, c.refused)
			}
			if refusal != nil && refusal.Error != "invalid_dpop_proof" {
				t.Fatalf("error = %s", refusal.Error)
			}
		})
	}
}
