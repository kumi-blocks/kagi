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

package object

import (
	"fmt"
	"net"
	"strings"
)

// The keys of a tenant's IP allowlist (ADR 32): console holds the people's networks, api the apps'.
const (
	IpAllowlistConsole = "console"
	IpAllowlistApi     = "api"
)

// IpAllowlistEntry is one network a tenant's people or apps may reach Kagi from. Casdoor's IpWhitelist is one
// comma list of 200 characters with neither label nor key, so the allowlist is its own column.
type IpAllowlistEntry struct {
	Cidr  string `json:"cidr"`
	Label string `json:"label"`
	Key   string `json:"key"`
}

// IsKumiIpAllowed says ip may get a token of the organization under key: a key without entries lets every IP in.
func IsKumiIpAllowed(org *Organization, key string, ip string) bool {
	if org == nil {
		return true
	}
	parsed := net.ParseIP(strings.TrimSpace(ip))
	listed := false
	for _, entry := range org.IpAllowlist {
		if entry == nil || entry.Key != key {
			continue
		}
		listed = true
		if _, network, err := net.ParseCIDR(entry.Cidr); err == nil && parsed != nil && network.Contains(parsed) {
			return true
		}
	}
	return !listed
}

// checkKumiIpAllowlist refuses a token of the organization to an IP its allowlist leaves out, under key.
func checkKumiIpAllowlist(organization string, key string, ip string) (*TokenError, error) {
	org, err := getOrganization("admin", organization)
	if err != nil {
		return nil, err
	}
	if IsKumiIpAllowed(org, key, ip) {
		return nil, nil
	}
	return &TokenError{
		Error:            UnauthorizedClient,
		ErrorDescription: fmt.Sprintf("the IP is not in the %s allowlist of the tenant", key),
	}, nil
}

// checkKumiAppNetwork is the allowlist for a token of the application itself. A connection passes: the list protects a
// secret of the tenant that may leak, and the proof of a connection is the key of the service (ADR 43 section 7).
func checkKumiAppNetwork(application *Application, ip string) (*TokenError, error) {
	if application.KumiConnection {
		return nil, nil
	}
	return checkKumiIpAllowlist(application.Organization, IpAllowlistApi, ip)
}
