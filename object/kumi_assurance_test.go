package object

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/kumi-blocks/kagi/kumi"
)

func TestKumiAuthMethodsAreAlwaysOnAPersonAndNeverOnAnApp(t *testing.T) {
	if readKumiAuthMethods(&User{Type: "application"}, []string{"pwd"}) != nil {
		t.Fatal("an app's token has no amr")
	}
	if got := readKumiAuthMethods(&User{Type: "normal-user"}, nil); got == nil || len(got) != 0 {
		t.Fatalf("a person's token always has amr: %v", got)
	}
	if got := readKumiAuthMethods(&User{Type: "normal-user"}, []string{"pwd", "otp", "mfa"}); !slices.Equal(got, []string{"pwd", "otp", "mfa"}) {
		t.Fatalf("amr = %v", got)
	}
	claims := getClaimsCustom(Claims{User: &User{}, Amr: []string{}, RegisteredClaims: jwt.RegisteredClaims{}}, nil, nil)
	if amr, ok := claims["amr"]; !ok || len(amr.([]string)) != 0 {
		t.Fatalf("an empty amr must still reach the token: %v", claims)
	}
}

func TestKumiSubjectOfAnAppIsItsClientId(t *testing.T) {
	application := &Application{Owner: "admin", Name: "acme-payments", ClientId: "acme.payments"}
	if got := readKumiSubject(application, &User{Owner: "admin", Id: application.GetId(), Type: "application"}); got != "acme.payments" {
		t.Fatalf("an app's sub = %q", got)
	}
	if got := readKumiSubject(application, &User{Owner: "acme", Id: "6b1f0c1e-person", Type: "normal-user"}); got != "6b1f0c1e-person" {
		t.Fatalf("a person's sub = %q", got)
	}
}

func signKumiTestToken(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jwt.NewWithClaims(jwt.SigningMethodES256, claims).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestKumiIssuedTokenRefusesUnboundMoneyAndAResourceWithoutScope(t *testing.T) {
	cases := []struct {
		name     string
		claims   jwt.MapClaims
		resource string
		want     string
	}{
		{"unbound money", jwt.MapClaims{"scope": "kura:transactions:write"}, "", InvalidRequest},
		{"bound money", jwt.MapClaims{"scope": "kura:transactions:write", "cnf": map[string]any{"jkt": "x"}}, "", ""},
		{"resource without scope", jwt.MapClaims{"scope": ""}, "urn:kumi:nagare", InvalidTarget},
		{"read without binding", jwt.MapClaims{"scope": "kura:ledgers:read", "amr": []string{"pwd"}}, "urn:kumi:kura", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := buildKumiIssuedTokenError(signKumiTestToken(t, tc.claims), tc.resource)
			if (got == nil && tc.want != "") || (got != nil && got.Error != tc.want) {
				t.Fatalf("token error = %+v, want %q", got, tc.want)
			}
		})
	}
	if got := buildKumiIssuedTokenError("not a token", ""); got == nil || got.Error != EndpointError {
		t.Fatalf("token error = %+v", got)
	}
}

func TestKumiCodeIsRefusedAtAuthorizeOnlyForAResourceWithoutScope(t *testing.T) {
	if got := buildKumiTokenTargetError(signKumiTestToken(t, jwt.MapClaims{"scope": ""}), "urn:kumi:nagare"); got == nil || got.Error != InvalidTarget {
		t.Fatalf("token error = %+v", got)
	}
	if got := buildKumiTokenTargetError(signKumiTestToken(t, jwt.MapClaims{"scope": "kura:transactions:write"}), "urn:kumi:kura"); got != nil {
		t.Fatalf("money waits for the DPoP proof of the redemption: %+v", got)
	}
	if got := buildKumiTokenTargetError("not a token", ""); got == nil || got.Error != EndpointError {
		t.Fatalf("token error = %+v", got)
	}
}

func TestKumiCodeWithMoneyIsRedeemedOnlyWithADPoPProof(t *testing.T) {
	money := signKumiTestToken(t, jwt.MapClaims{"scope": "kura:ledgers:read kura:transactions:write"})
	if got := buildKumiMoneyBindingError(money, ""); got == nil || got.Error != InvalidRequest {
		t.Fatalf("token error = %+v", got)
	}
	if got := buildKumiMoneyBindingError(money, "thumbprint"); got != nil {
		t.Fatalf("token error = %+v", got)
	}
	if got := buildKumiMoneyBindingError(signKumiTestToken(t, jwt.MapClaims{"scope": "kura:ledgers:read"}), ""); got != nil {
		t.Fatalf("token error = %+v", got)
	}
}

func TestKumiResourceMustNameAProduct(t *testing.T) {
	if checkKumiResource("") != nil || checkKumiResource("urn:kumi:kura") != nil {
		t.Fatal("a known resource or none is accepted")
	}
	if got := checkKumiResource("https://kura.example"); got == nil || got.Error != InvalidTarget {
		t.Fatalf("token error = %+v", got)
	}
}

func TestKumiRefreshKeepsTheAuthMethodsOfTheGrant(t *testing.T) {
	raw := signKumiTestToken(t, jwt.MapClaims{"amr": []string{"fed", "otp", "mfa"}})
	if got := readKumiTokenAuthMethods(raw); !slices.Equal(got, []string{"fed", "otp", "mfa"}) {
		t.Fatalf("amr = %v", got)
	}
	if readKumiTokenAuthMethods(signKumiTestToken(t, jwt.MapClaims{})) != nil || readKumiTokenAuthMethods("garbage") != nil {
		t.Fatal("an app's token and garbage have no amr")
	}
}

func TestKumiDPoPProofTakesOnlyES256(t *testing.T) {
	const htu = "https://kagi.test/api/login/oauth/access_token"
	cases := map[jose.SignatureAlgorithm]elliptic.Curve{jose.ES256: elliptic.P256(), jose.ES384: elliptic.P384()}
	for alg, curve := range cases {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, (&jose.SignerOptions{EmbedJWK: true}).WithType("dpop+jwt"))
		if err != nil {
			t.Fatal(err)
		}
		object, err := signer.Sign([]byte(`{"jti":"` + string(alg) + `","htm":"POST","htu":"` + htu + `","iat":` + strconv.FormatInt(time.Now().Unix(), 10) + `}`))
		if err != nil {
			t.Fatal(err)
		}
		proof, err := object.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		_, err = ValidateDPoPProof(proof, "POST", htu, "")
		if accepted := err == nil; accepted != (alg == jose.ES256) {
			t.Errorf("%s proof accepted = %v, err %v", alg, accepted, err)
		}
	}
	if !slices.Equal(DPoPSigningAlgs, kumi.DPoPAlgorithms) {
		t.Fatalf("discovery announces %v", DPoPSigningAlgs)
	}
}
