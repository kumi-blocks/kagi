// Copyright 2022 The Casdoor Authors. All Rights Reserved.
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
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/beego/beego/v2/server/web"
	"github.com/kumi-blocks/kagi/util"
	"github.com/xorm-io/core"
)

var (
	CasdoorApplication  = "app-built-in"
	CasdoorOrganization = "built-in"
)

type SessionInfo struct {
	SessionId      string `json:"sessionId"`
	CreatedTime    string `json:"createdTime"`
	LastActiveTime string `json:"lastActiveTime"`
	ExpireTime     string `json:"expireTime"`
	Ip             string `json:"ip"`
	UserAgent      string `json:"userAgent"`
}

type Session struct {
	Owner       string `xorm:"varchar(100) notnull pk" json:"owner"`
	Name        string `xorm:"varchar(100) notnull pk" json:"name"`
	Application string `xorm:"varchar(100) notnull pk" json:"application"`
	CreatedTime string `xorm:"varchar(100)" json:"createdTime"`

	SessionId    []string       `json:"sessionId"`
	SessionInfos []*SessionInfo `xorm:"mediumtext" json:"sessionInfos"`
}

func GetSessions(owner string) ([]*Session, error) {
	sessions := []*Session{}
	var err error
	if owner != "" {
		err = ormer.Engine.Desc("created_time").Where("owner = ?", owner).Find(&sessions)
	} else {
		err = ormer.Engine.Desc("created_time").Find(&sessions)
	}
	if err != nil {
		return sessions, err
	}

	return sessions, nil
}

func GetUserSessions(owner string, name string) ([]*Session, error) {
	sessions := []*Session{}

	err := ormer.Engine.Desc("created_time").Where("owner = ? and name = ?", owner, name).Find(&sessions)
	if err != nil {
		return sessions, err
	}

	return sessions, nil
}

func GetSingleSession(id string) (*Session, error) {
	owner, name, application := util.GetOwnerAndNameAndOtherFromId(id)
	session := Session{Owner: owner, Name: name, Application: application}
	get, err := ormer.Engine.Get(&session)
	if err != nil {
		return &session, err
	}

	if !get {
		return nil, nil
	}

	return &session, nil
}

// updateSessionIds forces the columns, because xorm skips an emptied SessionInfos otherwise
func updateSessionIds(session *Session) (bool, error) {
	affected, err := ormer.Engine.ID(core.PK{session.Owner, session.Name, session.Application}).Cols("session_id", "session_infos").Update(session)
	if err != nil {
		return false, err
	}

	return affected != 0, nil
}

func removeExtraSessionIds(session *Session) {
	if len(session.SessionId) > 100 {
		session.SessionId = session.SessionId[(len(session.SessionId) - 100):]
	}
}

// pruneSessionInfos drops the infos whose session id is no longer held by the row
func pruneSessionInfos(session *Session) {
	infos := []*SessionInfo{}
	for _, info := range session.SessionInfos {
		if info != nil && slices.Contains(session.SessionId, info.SessionId) {
			infos = append(infos, info)
		}
	}
	session.SessionInfos = infos
}

func mergeSessionInfos(dst []*SessionInfo, src []*SessionInfo) []*SessionInfo {
	for _, info := range src {
		index := slices.IndexFunc(dst, func(i *SessionInfo) bool { return i != nil && i.SessionId == info.SessionId })
		if index >= 0 {
			dst[index] = info
		} else {
			dst = append(dst, info)
		}
	}
	return dst
}

func AddSession(session *Session) (bool, error) {
	dbSession, err := GetSingleSession(session.GetId())
	if err != nil {
		return false, err
	}

	if dbSession == nil {
		session.CreatedTime = util.GetCurrentTime()

		affected, err := ormer.Engine.Insert(session)
		if err != nil {
			return false, err
		}

		return affected != 0, nil
	} else {
		m := make(map[string]struct{})
		for _, v := range dbSession.SessionId {
			m[v] = struct{}{}
		}
		for _, v := range session.SessionId {
			if _, exists := m[v]; !exists {
				dbSession.SessionId = append(dbSession.SessionId, v)
			}
		}

		removeExtraSessionIds(dbSession)

		dbSession.SessionInfos = mergeSessionInfos(dbSession.SessionInfos, session.SessionInfos)
		pruneSessionInfos(dbSession)

		return updateSessionIds(dbSession)
	}
}

func DeleteAllUserSessions(owner string, name string) (bool, error) {
	// Destroy the real Beego sessions before dropping the rows, otherwise the user would
	// disappear from the Sessions UI while still being signed in
	sessions, err := GetUserSessions(owner, name)
	if err != nil {
		return false, err
	}

	sessionIds := []string{}
	for _, session := range sessions {
		sessionIds = append(sessionIds, session.SessionId...)
	}

	_, err = ExpireTokensBySessionIds(owner, name, sessionIds)
	if err != nil {
		return false, err
	}

	DeleteBeegoSession(sessionIds)

	affected, err := ormer.Engine.Where("owner = ? and name = ?", owner, name).Delete(&Session{})
	if err != nil {
		return false, err
	}

	return affected != 0, nil
}

var (
	sessionActiveTimes      = map[string]int64{}
	sessionActiveTimesMutex sync.Mutex
)

// UpdateSessionLastActiveTime records the activity of a signed-in Beego session, at most once
// a minute per session id so that the Session rows are not written on every request
func UpdateSessionLastActiveTime(owner string, name string, beegoSessionId string) error {
	now := time.Now().Unix()
	sessionActiveTimesMutex.Lock()
	if now-sessionActiveTimes[beegoSessionId] < 60 {
		sessionActiveTimesMutex.Unlock()
		return nil
	}
	if len(sessionActiveTimes) > 10000 {
		sessionActiveTimes = map[string]int64{}
	}
	sessionActiveTimes[beegoSessionId] = now
	sessionActiveTimesMutex.Unlock()

	sessions, err := GetUserSessions(owner, name)
	if err != nil {
		return err
	}

	for _, session := range sessions {
		index := slices.IndexFunc(session.SessionInfos, func(i *SessionInfo) bool { return i != nil && i.SessionId == beegoSessionId })
		if index < 0 {
			continue
		}

		// only session_infos is written, so a session id added by a concurrent sign-in is not dropped
		session.SessionInfos[index].LastActiveTime = util.GetCurrentTime()
		_, err = ormer.Engine.ID(core.PK{session.Owner, session.Name, session.Application}).Cols("session_infos").Update(session)
		if err != nil {
			return err
		}
	}

	return nil
}

func DeleteBeegoSession(sessionIds []string) {
	for _, sessionId := range sessionIds {
		// The error is ignored on purpose: an already expired or destroyed session id
		// must not stop the remaining ones from being destroyed
		_ = web.GlobalSessions.GetProvider().SessionDestroy(context.Background(), sessionId)
	}
}

func GetSessionIdHash(sessionId string) string {
	hash := sha256.Sum256([]byte(sessionId))
	return hex.EncodeToString(hash[:])
}

func (session *Session) GetId() string {
	return fmt.Sprintf("%s/%s/%s", session.Owner, session.Name, session.Application)
}
