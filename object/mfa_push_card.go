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
	"errors"
	"sync"
	"time"
)

const (
	PushChallengePending  = "Pending"
	PushChallengeApproved = "Approved"
	PushChallengeDenied   = "Denied"
	PushChallengeExpired  = "Expired"

	pushChallengeLifetime = 5 * time.Minute
)

// PushChallenge is a sign-in waiting for the user to confirm it on the phone
type PushChallenge struct {
	Id          string    `json:"id"`
	UserId      string    `json:"userId"`
	Provider    string    `json:"-"`
	Receiver    string    `json:"-"`
	Application string    `json:"application"`
	Ip          string    `json:"ip"`
	Location    string    `json:"location"`
	UserAgent   string    `json:"userAgent"`
	Status      string    `json:"status"`
	CreatedTime time.Time `json:"createdTime"`
}

var pushChallenges sync.Map

func getPushChallenge(id string) *PushChallenge {
	value, ok := pushChallenges.Load(id)
	if !ok {
		return nil
	}
	challenge := value.(*PushChallenge)
	if challenge.Status == PushChallengePending && time.Since(challenge.CreatedTime) > pushChallengeLifetime {
		challenge.Status = PushChallengeExpired
	}
	if time.Since(challenge.CreatedTime) > 2*pushChallengeLifetime {
		pushChallenges.Delete(id)
		return nil
	}
	return challenge
}

// GetPushChallenge returns the challenge for the confirmation page and the sign-in page waiting for it
func GetPushChallenge(id string) *PushChallenge {
	if id == "" {
		return nil
	}
	return getPushChallenge(id)
}

// consumePushChallenge is the passcode check of the push MFA: the passcode is the id of a challenge that the
// user has approved for the same provider and receiver, and it works once
func consumePushChallenge(id string, provider string, receiver string) error {
	challenge := GetPushChallenge(id)
	if challenge == nil || challenge.Provider != provider || challenge.Receiver != receiver {
		return errors.New("the sign-in request doesn't exist or has expired, please send it again")
	}
	switch challenge.Status {
	case PushChallengeApproved:
		pushChallenges.Delete(id)
		return nil
	case PushChallengeDenied:
		pushChallenges.Delete(id)
		return errors.New("the sign-in request was denied on the phone")
	case PushChallengeExpired:
		return errors.New("the sign-in request has expired, please send it again")
	default:
		return errors.New("the sign-in request hasn't been confirmed on the phone yet")
	}
}
