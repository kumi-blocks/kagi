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

	"github.com/kumi-blocks/kagi/util"
	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

type Tool struct {
	mcpsdk.Tool
	IsAllowed       bool `json:"isAllowed"`
	RequireApproval bool `json:"requireApproval"`
}

type Server struct {
	Owner       string `xorm:"varchar(100) notnull pk" json:"owner"`
	Name        string `xorm:"varchar(100) notnull pk" json:"name"`
	CreatedTime string `xorm:"varchar(100)" json:"createdTime"`
	UpdatedTime string `xorm:"varchar(100)" json:"updatedTime"`
	DisplayName string `xorm:"varchar(100)" json:"displayName"`

	Url         string  `xorm:"varchar(500)" json:"url"`
	Token       string  `xorm:"mediumtext" json:"token"`
	TokenHeader string  `xorm:"varchar(100)" json:"tokenHeader"`
	Application string  `xorm:"varchar(100)" json:"application"`
	Tools       []*Tool `xorm:"mediumtext" json:"tools"`

	// IdentityHeader is the request header that carries the caller's identity token to the upstream MCP server
	IdentityHeader string `xorm:"varchar(100)" json:"identityHeader"`
	// EnableToolPermissions makes every tool call need an "MCP tool" permission of the user and of the agent
	EnableToolPermissions bool `json:"enableToolPermissions"`
}

func (server *Server) GetTool(name string) *Tool {
	for _, tool := range server.Tools {
		if tool.Name == name {
			return tool
		}
	}
	return nil
}

func GetServers(owner string) ([]*Server, error) {
	servers := []*Server{}
	err := ormer.Engine.Desc("created_time").Find(&servers, &Server{Owner: owner})
	if err != nil {
		return nil, err
	}

	return servers, nil
}

func getServer(owner string, name string) (*Server, error) {
	server := Server{Owner: owner, Name: name}
	existed, err := ormer.Engine.Get(&server)
	if err != nil {
		return nil, err
	}

	if existed {
		return &server, nil
	}
	return nil, nil
}

func GetServer(id string) (*Server, error) {
	owner, name := util.GetOwnerAndNameFromIdNoCheck(id)
	return getServer(owner, name)
}

func (server *Server) GetId() string {
	return fmt.Sprintf("%s/%s", server.Owner, server.Name)
}

// IsServerAllowed reports whether a user of the server's organization may use an MCP server through the proxy:
// the users who may sign in to the application of the server
func IsServerAllowed(user *User, owner string, name string) (bool, error) {
	server, err := GetServer(util.GetId(owner, name))
	if err != nil || server == nil || server.Application == "" || user.Owner != owner {
		return false, err
	}

	application, err := getApplication("admin", server.Application)
	if err != nil || application == nil {
		return false, err
	}
	if application.Organization != owner && !application.IsShared {
		return false, nil
	}

	return CheckLoginPermission(user.GetId(), application)
}

// UserMcpServer is an MCP server as the agents of a user see it: only its gateway address and its allowed tools
type UserMcpServer struct {
	Owner                 string         `json:"owner"`
	Name                  string         `json:"name"`
	DisplayName           string         `json:"displayName"`
	Url                   string         `json:"url"`
	EnableToolPermissions bool           `json:"enableToolPermissions"`
	Tools                 []*UserMcpTool `json:"tools"`
}

type UserMcpTool struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}
