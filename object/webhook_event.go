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
	"github.com/xorm-io/core"
)

// WebhookEventStatus represents the delivery state of a webhook event (stored in DB column "state")
type WebhookEventStatus string

const (
	WebhookEventStatusPending  WebhookEventStatus = "Pending"
	WebhookEventStatusSuccess  WebhookEventStatus = "Success"
	WebhookEventStatusFailed   WebhookEventStatus = "Failed"
	WebhookEventStatusRetrying WebhookEventStatus = "Retrying"
)

// WebhookEvent represents a webhook delivery event with retry and replay capability
type WebhookEvent struct {
	Owner       string `xorm:"varchar(100) notnull pk" json:"owner"`
	Name        string `xorm:"varchar(100) notnull pk" json:"name"`
	CreatedTime string `xorm:"varchar(100)" json:"createdTime"`
	UpdatedTime string `xorm:"varchar(100)" json:"updatedTime"`

	Webhook      string             `xorm:"varchar(200) index" json:"webhook"`
	Organization string             `xorm:"varchar(100) index" json:"organization"`
	EventType    string             `xorm:"varchar(100)" json:"eventType"`
	State        WebhookEventStatus `xorm:"varchar(50) index" json:"state"`

	// Payload stores the event data (Record)
	Payload string `xorm:"mediumtext" json:"payload"`

	// Extended user data if applicable
	ExtendedUser string `xorm:"mediumtext" json:"extendedUser"`

	// Delivery tracking
	AttemptCount  int    `xorm:"int default 0" json:"attemptCount"`
	MaxRetries    int    `xorm:"int default 3" json:"maxRetries"`
	NextRetryTime string `xorm:"varchar(100)" json:"nextRetryTime"`

	// Last delivery response
	LastStatusCode int    `xorm:"int" json:"lastStatusCode"`
	LastResponse   string `xorm:"mediumtext" json:"lastResponse"`
	LastError      string `xorm:"mediumtext" json:"lastError"`
}

func GetPendingWebhookEvents(limit int, excludedWebhooks []string) ([]*WebhookEvent, error) {
	events := []*WebhookEvent{}
	currentTime := util.GetCurrentTime()

	session := ormer.Engine.
		Where("state = ? OR state = ?", WebhookEventStatusPending, WebhookEventStatusRetrying).
		And("(next_retry_time = '' OR next_retry_time <= ?)", currentTime)
	if len(excludedWebhooks) > 0 {
		session = session.NotIn("webhook", excludedWebhooks)
	}

	err := session.
		Asc("created_time").
		Limit(limit).
		Find(&events)
	if err != nil {
		return nil, err
	}

	return events, nil
}

func AddWebhookEvent(event *WebhookEvent) (bool, error) {
	if event.Name == "" {
		event.Name = util.GenerateId()
	}
	if event.CreatedTime == "" {
		event.CreatedTime = util.GetCurrentTime()
	}
	if event.UpdatedTime == "" {
		event.UpdatedTime = util.GetCurrentTime()
	}
	if event.State == "" {
		event.State = WebhookEventStatusPending
	}

	affected, err := ormer.Engine.Insert(event)
	if err != nil {
		return false, err
	}

	return affected != 0, nil
}

func UpdateWebhookEventState(event *WebhookEvent, state WebhookEventStatus, statusCode int, response string, err error) (bool, error) {
	event.State = state
	event.LastStatusCode = statusCode
	event.LastResponse = response
	event.UpdatedTime = util.GetCurrentTime()

	if state != WebhookEventStatusRetrying {
		event.NextRetryTime = ""
	}

	if err != nil {
		event.LastError = err.Error()
	} else {
		event.LastError = ""
	}

	affected, dbErr := ormer.Engine.ID(core.PK{event.Owner, event.Name}).
		Cols("state", "last_status_code", "last_response", "last_error", "updated_time", "attempt_count", "max_retries", "next_retry_time").
		Update(event)

	if dbErr != nil {
		return false, dbErr
	}

	return affected != 0, nil
}

func (e *WebhookEvent) GetId() string {
	return fmt.Sprintf("%s/%s", e.Owner, e.Name)
}

// CreateWebhookEventFromRecord creates a webhook event from a record
func CreateWebhookEventFromRecord(webhook *Webhook, record *Record, extendedUser *User) (*WebhookEvent, error) {
	maxRetries := webhook.MaxRetries
	if maxRetries <= 0 {
		maxRetries = 3
	}

	event := &WebhookEvent{
		Owner:        webhook.Owner,
		Name:         util.GenerateId(),
		CreatedTime:  util.GetCurrentTime(),
		UpdatedTime:  util.GetCurrentTime(),
		Webhook:      webhook.GetId(),
		Organization: record.Organization,
		EventType:    record.Action,
		State:        WebhookEventStatusPending,
		Payload:      util.StructToJson(record),
		AttemptCount: 0,
		MaxRetries:   maxRetries,
	}

	if extendedUser != nil {
		event.ExtendedUser = util.StructToJson(extendedUser)
	}

	_, err := AddWebhookEvent(event)
	if err != nil {
		return nil, err
	}

	return event, nil
}
