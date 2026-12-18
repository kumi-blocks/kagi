// Copyright 2026 The Casdoor Authors. All Rights Reserved.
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

package object

import (
	"fmt"
	"strings"

	"github.com/kumi-blocks/kagi/i18n"
)

// ConsentRecord represents the data for OAuth consent API requests/responses
type ConsentRecord struct {
	// owner/name
	Application   string   `json:"application"`
	GrantedScopes []string `json:"grantedScopes"`
	DeniedScopes  []string `json:"deniedScopes,omitempty"`
}

// ScopeDescription represents a human-readable description of an OAuth scope
type ScopeDescription struct {
	Scope       string `json:"scope"`
	DisplayName string `json:"displayName"`
	Description string `json:"description"`
}

// parseScopes converts a space-separated scope string to a slice
func parseScopes(scopeStr string) []string {
	if scopeStr == "" {
		return []string{}
	}
	scopes := strings.Split(scopeStr, " ")
	var result []string
	for _, scope := range scopes {
		trimmed := strings.TrimSpace(scope)
		if trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}

func getCustomScopeSet(application *Application) map[string]bool {
	res := map[string]bool{}
	for _, customScope := range application.CustomScopes {
		if customScope != nil && customScope.Scope != "" {
			res[customScope.Scope] = true
		}
	}
	return res
}

func getConsentRecord(userObj *User, application *Application) *ConsentRecord {
	appId := application.GetId()
	for i := range userObj.ApplicationScopes {
		if userObj.ApplicationScopes[i].Application == appId {
			return &userObj.ApplicationScopes[i]
		}
	}
	return nil
}

// GetConsentedScope removes the custom scopes the user has denied from the requested scope
func GetConsentedScope(userObj *User, application *Application, scopeStr string) string {
	record := getConsentRecord(userObj, application)
	if record == nil || len(record.DeniedScopes) == 0 {
		return scopeStr
	}

	customScopeSet := getCustomScopeSet(application)
	deniedSet := map[string]bool{}
	for _, scope := range record.DeniedScopes {
		if customScopeSet[scope] {
			deniedSet[scope] = true
		}
	}

	scopes := parseScopes(scopeStr)
	res := []string{}
	for _, scope := range scopes {
		if !deniedSet[scope] {
			res = append(res, scope)
		}
	}
	if len(res) == len(scopes) {
		return scopeStr
	}
	return strings.Join(res, " ")
}

func validateCustomScopes(customScopes []*ScopeDescription, lang string) error {
	for _, scope := range customScopes {
		if scope == nil || strings.TrimSpace(scope.Scope) == "" {
			return fmt.Errorf("%s: custom scope name", i18n.Translate(lang, "general:Missing parameter"))
		}
	}
	return nil
}
