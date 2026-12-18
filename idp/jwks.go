// Copyright 2026 The Kumi Authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package idp

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// The issuer's key set is kept for jwksMaxAge; a key ID it does not hold fetches it again, at most once per
// jwksRefreshInterval, so a rotation at the provider is picked up and an unknown kid cannot flood the issuer
var (
	jwksMaxAge          = time.Hour
	jwksRefreshInterval = time.Minute
)

type issuerKeySet struct {
	keySet    jose.JSONWebKeySet
	fetchedAt time.Time
}

var (
	issuerKeySets      = map[string]*issuerKeySet{}
	issuerKeySetsMutex sync.Mutex
)

func getIssuerKey(client *http.Client, jwksUri string, kid string, alg string) (interface{}, error) {
	issuerKeySetsMutex.Lock()
	defer issuerKeySetsMutex.Unlock()

	cached := issuerKeySets[jwksUri]
	if cached != nil && time.Since(cached.fetchedAt) < jwksMaxAge {
		if key := findIssuerKey(cached.keySet, kid, alg); key != nil {
			return key, nil
		}
		if time.Since(cached.fetchedAt) < jwksRefreshInterval {
			return nil, fmt.Errorf("no key %q in the issuer's JWKS", kid)
		}
	}

	keySet, err := fetchIssuerKeySet(client, jwksUri)
	if err != nil {
		return nil, err
	}
	issuerKeySets[jwksUri] = &issuerKeySet{keySet: *keySet, fetchedAt: time.Now()}
	if key := findIssuerKey(*keySet, kid, alg); key != nil {
		return key, nil
	}
	return nil, fmt.Errorf("no key %q in the issuer's JWKS", kid)
}

// findIssuerKey answers the public signing key of the kid, or the only signing key when the token names none
func findIssuerKey(keySet jose.JSONWebKeySet, kid string, alg string) interface{} {
	var candidates []jose.JSONWebKey
	for _, key := range keySet.Keys {
		if key.Use == "enc" || (key.Algorithm != "" && key.Algorithm != alg) || !key.Valid() {
			continue
		}
		if kid == "" || key.KeyID == kid {
			candidates = append(candidates, key)
		}
	}
	if len(candidates) != 1 {
		return nil
	}
	return candidates[0].Public().Key
}

func fetchIssuerKeySet(client *http.Client, jwksUri string) (*jose.JSONWebKeySet, error) {
	resp, err := client.Get(jwksUri)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to get the issuer's JWKS from: %s, status: %d", jwksUri, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	keySet := &jose.JSONWebKeySet{}
	if err = json.Unmarshal(data, keySet); err != nil {
		return nil, fmt.Errorf("failed to parse the issuer's JWKS from: %s: %v", jwksUri, err)
	}
	return keySet, nil
}
