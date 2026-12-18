package kumi

import "testing"

func TestMinLengthOptionRoundTrips(t *testing.T) {
	options := []string{"Aa123", BuildMinLengthOption(14), "SpecialChar"}

	if got := ReadMinLength(options); got != 14 {
		t.Fatalf("min length = %d", got)
	}
	if got := ReadMinLength([]string{"AtLeast8", "KumiMinLength:x"}); got != 0 {
		t.Fatalf("min length = %d", got)
	}
}

func TestPrivateMessagingHostsAreRefusedByDefault(t *testing.T) {
	t.Setenv(privateMessagingHostsEnv, "")
	if AllowsPrivateMessagingHosts() {
		t.Fatal("allowed without the flag")
	}
	t.Setenv(privateMessagingHostsEnv, "true")
	if !AllowsPrivateMessagingHosts() {
		t.Fatal("refused with the flag")
	}
}
