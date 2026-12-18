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
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"net/url"
	"time"

	"github.com/beevik/etree"
	"github.com/kumi-blocks/kagi/util"
	dsig "github.com/russellhaering/goxmldsig"
)

type SamlLogoutRequest struct {
	XMLName        xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol LogoutRequest"`
	ID             string   `xml:"ID,attr"`
	Issuer         string   `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
	NameId         string   `xml:"urn:oasis:names:tc:SAML:2.0:assertion NameID"`
	SessionIndexes []string `xml:"urn:oasis:names:tc:SAML:2.0:protocol SessionIndex"`
}

// logoutUserSession ends one Casdoor session and tells the OIDC and SAML applications signed in with it
func logoutUserSession(user *User, sessionId string, host string) error {
	tokens, err := GetActiveTokensByUser(user.Owner, user.Name)
	if err != nil {
		return err
	}

	sessionTokens := []*Token{}
	for _, token := range tokens {
		if token.SessionId == sessionId {
			sessionTokens = append(sessionTokens, token)
		}
	}

	sendBackchannelLogoutForTokens(user, sessionTokens, sessionId, host)
	SendSamlLogout(user.Owner, user.Name, []string{sessionId}, host)

	err = DeleteUserSessionId(user.Owner, user.Name, sessionId)
	if err != nil {
		return err
	}
	DeleteBeegoSession([]string{sessionId})

	go func() {
		_ = SendSsoLogoutNotifications(user, []string{sessionId}, sessionTokens)
	}()

	return nil
}

// SendSamlLogout sends a signed LogoutRequest to the SingleLogoutService of every SAML SP the user
// signed in to, only for the given Casdoor sessions unless sessionIds is nil. Like the OIDC
// Back-Channel Logout, it is posted from the server and does not go through the browser.
func SendSamlLogout(owner string, name string, sessionIds []string, host string) {
	if sessionIds != nil && len(sessionIds) == 0 {
		return
	}

	samlSessions, err := getUserSamlSessions(owner, name, sessionIds)
	if err != nil {
		return
	}

	for _, samlSession := range samlSessions {
		err = deleteSamlSession(samlSession)
		if err != nil {
			continue
		}

		application, err := GetApplication(samlSession.Application)
		if err != nil || application == nil || application.SamlSingleLogoutUrl == "" {
			continue
		}

		logoutRequest, err := newSamlLogoutRequest(application, samlSession, host)
		if err != nil {
			continue
		}

		go postLogoutForm(application, application.SamlSingleLogoutUrl, url.Values{"SAMLRequest": {logoutRequest}})
	}
}

func newSamlLogoutRequest(application *Application, samlSession *SamlSession, host string) (string, error) {
	// The SP knows the IdP by the entity id it signed in with, which the host of a forced logout may not give
	originBackend := samlSession.IdpEntityId
	if originBackend == "" {
		_, originBackend = getOriginFromHost(host)
	}

	request := &etree.Element{Space: "samlp", Tag: "LogoutRequest"}
	request.CreateAttr("xmlns:samlp", "urn:oasis:names:tc:SAML:2.0:protocol")
	request.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	request.CreateAttr("ID", fmt.Sprintf("_%s", util.GenerateUUID()))
	request.CreateAttr("Version", "2.0")
	request.CreateAttr("IssueInstant", time.Now().UTC().Format(time.RFC3339))
	request.CreateAttr("Destination", application.SamlSingleLogoutUrl)
	request.CreateElement("saml:Issuer").SetText(originBackend)
	nameId := request.CreateElement("saml:NameID")
	nameId.CreateAttr("Format", samlSession.NameIdFormat)
	nameId.SetText(samlSession.NameId)
	request.CreateElement("samlp:SessionIndex").SetText(samlSession.SessionIndex)

	ctx, err := getSamlLogoutSigningContext(application)
	if err != nil {
		return "", err
	}

	return signSamlPostMessage(ctx, request)
}

func getSamlLogoutSigningContext(application *Application) (*dsig.SigningContext, error) {
	cert, err := getCertByApplication(application)
	if err != nil {
		return nil, err
	}
	if cert == nil {
		return nil, fmt.Errorf("please set a cert for the application first")
	}

	block, _ := pem.Decode([]byte(cert.Certificate))
	if block == nil {
		return nil, fmt.Errorf("the certificate field should not be empty for the cert: %s", cert.GetId())
	}
	certificate := base64.StdEncoding.EncodeToString(block.Bytes)

	return newSamlSigningContext(application, cert, certificate)
}

// signSamlPostMessage embeds the signature in the message, as the HTTP-POST binding requires
func signSamlPostMessage(ctx *dsig.SigningContext, element *etree.Element) (string, error) {
	signature, err := constructSamlSignature(ctx, element)
	if err != nil {
		return "", err
	}
	// the signature goes right after <saml:Issuer>
	element.InsertChildAt(1, signature)

	doc := etree.NewDocument()
	doc.SetRoot(element)
	xmlBytes, err := doc.WriteToBytes()
	if err != nil {
		return "", err
	}

	return base64.StdEncoding.EncodeToString(xmlBytes), nil
}
