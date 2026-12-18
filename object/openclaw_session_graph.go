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

type OpenClawSessionGraph struct {
	Nodes         []*OpenClawSessionGraphNode `json:"nodes"`
	Edges         []*OpenClawSessionGraphEdge `json:"edges"`
	Stats         OpenClawSessionGraphStats   `json:"stats"`
	RawTranscript *OpenClawRawTranscriptRef   `json:"rawTranscript,omitempty"`
}

type OpenClawSessionGraphNode struct {
	ID               string `json:"id"`
	ParentID         string `json:"parentId,omitempty"`
	OriginalParentID string `json:"originalParentId,omitempty"`
	EntryID          string `json:"entryId,omitempty"`
	ToolCallID       string `json:"toolCallId,omitempty"`
	Kind             string `json:"kind"`
	Timestamp        string `json:"timestamp"`
	Summary          string `json:"summary"`
	Tool             string `json:"tool,omitempty"`
	Query            string `json:"query,omitempty"`
	URL              string `json:"url,omitempty"`
	Path             string `json:"path,omitempty"`
	OK               *bool  `json:"ok,omitempty"`
	Error            string `json:"error,omitempty"`
	Text             string `json:"text,omitempty"`
	IsAnchor         bool   `json:"isAnchor"`
}

type OpenClawSessionGraphEdge struct {
	Source string `json:"source"`
	Target string `json:"target"`
}

type OpenClawSessionGraphStats struct {
	TotalNodes      int `json:"totalNodes"`
	TaskCount       int `json:"taskCount"`
	ToolCallCount   int `json:"toolCallCount"`
	ToolResultCount int `json:"toolResultCount"`
	FinalCount      int `json:"finalCount"`
	FailedCount     int `json:"failedCount"`
}
