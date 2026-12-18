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

package controllers

import (
	"errors"
	"fmt"

	"github.com/kumi-blocks/kagi/edition"
	"github.com/kumi-blocks/kagi/form"
	"github.com/kumi-blocks/kagi/object"
	"github.com/kumi-blocks/kagi/util"
)

func (c *ApiController) getCertLoginApplication(name string) (*object.Application, error) {
	application, err := object.GetApplication(util.GetId("admin", name))
	if err != nil {
		return nil, err
	}
	if application == nil {
		return nil, fmt.Errorf(c.T("auth:The application: %s does not exist"), name)
	}
	if !application.IsCertLoginEnabled() {
		return nil, errors.New(c.T("enterprise:The login method: login with certificate is not enabled for the application"))
	}
	if err = edition.Require(edition.Enterprise, edition.FeatureCertLogin); err != nil {
		return nil, err
	}
	return application, nil
}

// getCertLoginOrganization is the organization whose trusted CAs check the certificate: the application's own, or
// the one the user picked for a shared application
func getCertLoginOrganization(application *object.Application, organization string) string {
	if application.IsShared && organization != "" {
		return organization
	}
	return application.Organization
}

// checkCertSignin signs in with the ticket of /api/login/cert, or a certificate and its signature of a challenge
func (c *ApiController) checkCertSignin(authForm *form.AuthForm) (*object.User, error) {
	application, err := c.getCertLoginApplication(authForm.Application)
	if err != nil {
		return nil, err
	}
	lang := c.GetAcceptLanguage()

	var user *object.User
	if authForm.Code != "" {
		ticket, err := object.ConsumeCertLoginTicket(object.CertLoginKindTicket, authForm.Code, application, lang)
		if err != nil {
			return nil, err
		}
		user, err = object.GetUser(ticket.User)
		if err != nil {
			return nil, err
		}
		if user == nil || user.IsDeleted || user.IsForbidden {
			return nil, errors.New(c.T("check:The user is forbidden to sign in, please contact the administrator"))
		}
	} else {
		ders, err := object.ReadCertificateDers(authForm.Certificate)
		if err != nil {
			return nil, fmt.Errorf(c.T("enterprise:The certificate is invalid: %s"), err.Error())
		}
		signature, err := object.DecodeSignature(authForm.Signature)
		if err != nil {
			return nil, errors.New(c.T("enterprise:The signature of the challenge is invalid"))
		}
		// the challenge is used up by any attempt, a wrong signature included
		_, err = object.ConsumeCertLoginTicket(object.CertLoginKindChallenge, authForm.Nonce, application, lang)
		if err != nil {
			return nil, err
		}
		input := &object.CertLoginInput{Ders: ders, Message: []byte(authForm.Nonce), Signature: signature}
		user, _, err = object.VerifyCertLogin(getCertLoginOrganization(application, authForm.Organization), input, lang)
		if err != nil {
			return nil, err
		}
	}

	authForm.Organization = user.Owner
	authForm.Username = user.Name
	return user, nil
}
