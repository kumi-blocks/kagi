package kumi

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/kumi-blocks/libs/kumi-keys/go/awskms"
	"github.com/kumi-blocks/libs/kumi-keys/go/keys"
	"github.com/kumi-blocks/libs/kumi-keys/go/keys/localkey"
	"github.com/kumi-blocks/libs/kumi-keys/go/keys/vaulttransit"
)

const (
	PurposeTotp      = "totp"
	PurposeIdpToken  = "idp-token"
	PurposeAppSecret = "app-secret"
	PurposeIdpSecret = "idp-secret"
	PurposeToken     = "token"

	ciphertextPrefix = "kk1."
	callTimeout      = 10 * time.Second

	idTokenRingEnv       = "KEYS_ID_TOKEN_RING"
	idTokenRingSuffix    = "-id-token"
	publishedIdTokenKeys = 2
)

var ErrNotInitialized = errors.New("kumi: the key port is not initialized")

type port struct {
	keys        *keys.Keys
	ring        string
	idTokenRing string
}

var (
	mu      sync.RWMutex
	current *port
)

func Init(ctx context.Context) error {
	cfg, err := keys.ConfigFromEnv()
	if err != nil {
		return err
	}
	if cfg.SigningRing == "" {
		return keys.Rejectf("KEYS_SIGNING_RING is required")
	}
	if cfg.SigningAlgorithm != "" && cfg.SigningAlgorithm != keys.ES256 {
		return keys.Rejectf("the Casdoor fork signs only ES256, KEYS_SIGNING_ALGORITHM is %q", cfg.SigningAlgorithm)
	}
	k, err := keys.Open(ctx, cfg, localkey.Factory{}, vaulttransit.Factory{}, awskms.Factory{})
	if err != nil {
		return err
	}
	idTokenRing := readIdTokenRing(cfg.SigningRing)
	if idTokenRing == cfg.SigningRing {
		return keys.Rejectf("%s must differ from KEYS_SIGNING_RING: the id token never signs with the access token key", idTokenRingEnv)
	}
	for _, ring := range []string{cfg.SigningRing, idTokenRing} {
		if err = k.Signer().EnsureRing(ctx, ring, keys.ES256); err != nil {
			return err
		}
	}
	Use(k, cfg.SigningRing, idTokenRing)
	return nil
}

func readIdTokenRing(signingRing string) string {
	if ring := strings.TrimSpace(os.Getenv(idTokenRingEnv)); ring != "" {
		return ring
	}
	return signingRing + idTokenRingSuffix
}

func Use(k *keys.Keys, ring string, idTokenRing string) {
	mu.Lock()
	defer mu.Unlock()
	current = &port{keys: k, ring: ring, idTokenRing: idTokenRing}
}

func readPort() (*port, error) {
	mu.RLock()
	defer mu.RUnlock()
	if current == nil {
		return nil, ErrNotInitialized
	}
	return current, nil
}

func Sign(kid string, signingInput []byte) ([]byte, error) {
	p, err := readPort()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	return p.keys.Signer().Sign(ctx, p.ring, kid, signingInput)
}

// ReadSigner answers the signer of the opened port and the access token ring, for the rotation worker of Kagi
// in the same process
func ReadSigner() (keys.Signer, string, error) {
	p, err := readPort()
	if err != nil {
		return nil, "", err
	}
	return p.keys.Signer(), p.ring, nil
}

func SignIdToken(kid string, signingInput []byte) ([]byte, error) {
	p, err := readPort()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	return p.keys.Signer().Sign(ctx, p.idTokenRing, kid, signingInput)
}

// ListIdTokenKeys answers the newest versions of the id token ring, newest first: the first signs, the rest stay
// published for the id tokens they signed
func ListIdTokenKeys() ([]keys.SigningKeyVersion, error) {
	p, err := readPort()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	versions, err := p.keys.Signer().ListVersions(ctx, p.idTokenRing)
	if err != nil {
		return nil, err
	}
	res := []keys.SigningKeyVersion{}
	for _, v := range versions {
		if v.Algorithm == keys.ES256 {
			res = append(res, v)
		}
	}
	if len(res) == 0 {
		return nil, fmt.Errorf("kumi: the id token ring %q has no ES256 key", p.idTokenRing)
	}
	sort.SliceStable(res, func(i, j int) bool { return res[i].CreatedAt.After(res[j].CreatedAt) })
	if len(res) > publishedIdTokenKeys {
		res = res[:publishedIdTokenKeys]
	}
	return res, nil
}

func FindPublicKey(kid string) (crypto.PublicKey, error) {
	p, err := readPort()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	versions, err := p.keys.Signer().ListVersions(ctx, p.ring)
	if err != nil {
		return nil, err
	}
	for _, v := range versions {
		if v.KID == kid {
			if v.Algorithm != keys.ES256 {
				return nil, fmt.Errorf("kumi: the key %q of the ring %q is %s, not ES256", kid, p.ring, v.Algorithm)
			}
			return v.PublicKey, nil
		}
	}
	return nil, fmt.Errorf("kumi: the key %q is not in the ring %q", kid, p.ring)
}

func BuildPublicKeyPem(kid string) (string, error) {
	public, err := FindPublicKey(kid)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

func IsCiphertext(value string) bool {
	return strings.HasPrefix(value, ciphertextPrefix)
}

func Encrypt(purpose string, tenantID string, plaintext string) (string, error) {
	if plaintext == "" || IsCiphertext(plaintext) {
		return plaintext, nil
	}
	p, err := readPort()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	return p.keys.Cipher().Encrypt(ctx, keys.CipherContext{Purpose: purpose, TenantID: tenantID}, []byte(plaintext))
}

func Decrypt(purpose string, tenantID string, value string) (string, error) {
	if !IsCiphertext(value) {
		return value, nil
	}
	p, err := readPort()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	plaintext, err := p.keys.Cipher().Decrypt(ctx, keys.CipherContext{Purpose: purpose, TenantID: tenantID}, value)
	if err != nil {
		return "", err
	}
	return string(plaintext), nil
}
