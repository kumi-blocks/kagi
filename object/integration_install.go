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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/kumi-blocks/kagi/action"
)

type MarketplaceVersion struct {
	Version        string `json:"version"`
	CasdoorVersion string `json:"casdoorVersion"`
	Url            string `json:"url"`
	Sha256         string `json:"sha256"`
	PublishedAt    string `json:"publishedAt"`
}

type MarketplaceIntegration struct {
	Id                  string            `json:"id"`
	Type                string            `json:"type"`
	Name                map[string]string `json:"name"`
	Description         map[string]string `json:"description"`
	Author              string            `json:"author"`
	License             string            `json:"license"`
	Homepage            string            `json:"homepage"`
	Tags                []string          `json:"tags"`
	Categories          []string          `json:"categories"`
	Logo                string            `json:"logo"`
	Screenshots         []string          `json:"screenshots"`
	Verified            bool              `json:"verified"`
	RequiresGlobalAdmin bool              `json:"requiresGlobalAdmin"`
	Region              string            `json:"region"`
	Edition             string            `json:"edition"`
	// where the files of a paid integration are, the Marketplace server rather than the CDN
	BaseUrl string `json:"baseUrl,omitempty"`
	// the paid integration can be downloaded with this Casdoor's license
	Licensed bool                  `json:"licensed,omitempty"`
	Latest   string                `json:"latest"`
	Versions []*MarketplaceVersion `json:"versions"`
}

type MarketplaceRevoked struct {
	Id      string `json:"id"`
	Version string `json:"version"`
}

type MarketplaceIndex struct {
	SchemaVersion int                       `json:"schemaVersion"`
	GeneratedAt   string                    `json:"generatedAt"`
	BaseUrl       string                    `json:"baseUrl"`
	Integrations  []*MarketplaceIntegration `json:"integrations"`
	Revoked       []*MarketplaceRevoked     `json:"revoked"`
}

type IntegrationVariable struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Required bool   `json:"required"`
}

type IntegrationPermissions struct {
	Hosts []string `json:"hosts"`
}

type IntegrationManifest struct {
	Id          string                  `json:"id"`
	Type        string                  `json:"type"`
	Version     string                  `json:"version"`
	Name        map[string]string       `json:"name"`
	Variables   []*IntegrationVariable  `json:"variables"`
	Permissions *IntegrationPermissions `json:"permissions"`
	// the files an admin downloads to install elsewhere, such as the plugin of an API gateway
	Downloads []string `json:"downloads"`
}

type IntegrationBundle struct {
	Manifest *IntegrationManifest       `json:"manifest"`
	Files    map[string]json.RawMessage `json:"files"`
	// the license a paid integration was downloaded with, written into it by the Marketplace server
	License *BundleLicense `json:"license,omitempty"`

	// the directory the bundle was downloaded from, where the other files of the version are
	baseUrl string
	// a paid integration, whose files are downloaded with the license
	isPaid bool
	// installed from a file: the other files of the version were uploaded with the bundle
	isLocal    bool
	localFiles map[string][]byte
}

type BundleLicense struct {
	Id       string `json:"id"`
	Licensee string `json:"licensee"`
}

// actionFile is the action.json of an action: what it does and the module that does it
type actionFile struct {
	Kind   string `json:"kind"`
	Abi    int    `json:"abi"`
	Module string `json:"module"`
	Sha256 string `json:"sha256"`
	// push only: the user field that holds the receiver
	ReceiverField string `json:"receiverField"`
}

// the kinds of actions this Casdoor runs, and the provider category each one creates on install ("" for none)
var actionKindCategories = map[string]string{
	"payment":            "Payment",
	"sms":                "SMS",
	"push":               "Notification",
	"syncer":             "",
	"password-check":     "",
	"password-migration": "",
	"idp":                "OAuth",
	"idv":                "ID Verification",
	"cert":               "",
}

type IntegrationInstallRequest struct {
	Owner         string            `json:"owner"`
	Name          string            `json:"name"`
	IntegrationId string            `json:"integrationId"`
	Version       string            `json:"version"`
	Variables     map[string]string `json:"variables"`
	// theme: the application to restyle; provider: the application to add the provider to, optional
	Application string `json:"application"`
	// provider: the client the other identity provider issued
	ClientId     string `json:"clientId"`
	ClientSecret string `json:"clientSecret"`
	// installing from a file instead of the Marketplace: the bundle.json and, for an action, its module in base64
	Bundle string `json:"bundle"`
	Module string `json:"module"`
}

func getActionFile(bundle *IntegrationBundle) (*actionFile, error) {
	raw, ok := bundle.Files["action.json"]
	if !ok {
		return nil, fmt.Errorf("the action has no action.json")
	}

	file := &actionFile{}
	err := json.Unmarshal(raw, file)
	if err != nil {
		return nil, err
	}
	if file.Abi != action.Abi {
		return nil, fmt.Errorf("the action is built for abi %d, this Casdoor runs abi %d", file.Abi, action.Abi)
	}
	if _, ok := actionKindCategories[file.Kind]; !ok {
		return nil, fmt.Errorf("this Casdoor cannot run actions of kind: %s", file.Kind)
	}
	if file.Module == "" || strings.ContainsAny(file.Module, "/\\") || file.Sha256 == "" {
		return nil, fmt.Errorf("the action.json of the action has no valid module")
	}
	return file, nil
}

// getActionModule returns the module and allowed hosts of the action a provider of type Plugin runs.
func getActionModule(owner string, name string) ([]byte, []string, error) {
	integration, err := getIntegration(owner, name)
	if err != nil {
		return nil, nil, err
	}
	if integration == nil || integration.Type != "action" || integration.Module == "" {
		return nil, nil, fmt.Errorf("the action: %s is not installed in %s", name, owner)
	}

	module, err := base64.StdEncoding.DecodeString(integration.Module)
	if err != nil {
		return nil, nil, err
	}

	bundle := &IntegrationBundle{}
	err = json.Unmarshal([]byte(integration.Bundle), bundle)
	if err != nil {
		return nil, nil, err
	}
	hosts := []string{}
	if bundle.Manifest != nil && bundle.Manifest.Permissions != nil {
		hosts = bundle.Manifest.Permissions.Hosts
	}
	return module, hosts, nil
}
