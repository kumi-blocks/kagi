// Copyright 2021 The Casdoor Authors. All Rights Reserved.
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
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/beego/beego/v2/core/logs"
	"github.com/kumi-blocks/kagi/captcha"
	"github.com/kumi-blocks/kagi/object"
	"github.com/kumi-blocks/kagi/util"
)

const (
	ResponseTypeLogin   = "login"
	ResponseTypeCode    = "code"
	ResponseTypeToken   = "token"
	ResponseTypeIdToken = "id_token"
	ResponseTypeSaml    = "saml"
	ResponseTypeCas     = "cas"
	ResponseTypeDevice  = "device"
)

type Response struct {
	Status string      `json:"status"`
	Code   string      `json:"code,omitempty"`
	Msg    string      `json:"msg"`
	Sub    string      `json:"sub"`
	Name   string      `json:"name"`
	Data   interface{} `json:"data"`
	Data2  interface{} `json:"data2"`
	Data3  interface{} `json:"data3"`
}

type Captcha struct {
	Owner         string `json:"owner"`
	Name          string `json:"name"`
	Type          string `json:"type"`
	AppKey        string `json:"appKey"`
	Scene         string `json:"scene"`
	CaptchaId     string `json:"captchaId"`
	CaptchaImage  []byte `json:"captchaImage"`
	ClientId      string `json:"clientId"`
	ClientSecret  string `json:"clientSecret"`
	ClientId2     string `json:"clientId2"`
	ClientSecret2 string `json:"clientSecret2"`
	SubType       string `json:"subType"`
	ChallengeUrl  string `json:"challengeUrl,omitempty"`
}

// this API is used by "Api URL" of Flarum's FoF Passport plugin
// https://github.com/FriendsOfFlarum/passport
type LaravelResponse struct {
	Id              string `json:"id"`
	Name            string `json:"name"`
	Email           string `json:"email"`
	EmailVerifiedAt string `json:"email_verified_at"`
	CreatedAt       string `json:"created_at"`
	UpdatedAt       string `json:"updated_at"`
}

// Logout
// @Title Logout
// @Tag Login API
// @Description logout the current user
// @Param   id_token_hint   query        string  false        "id_token_hint"
// @Param   post_logout_redirect_uri    query    string  false     "post_logout_redirect_uri"
// @Param   client_id     query    string  false     "client_id"
// @Param   state     query    string  false     "state"
// @Success 200 {object} controllers.Response The Response object
// @router /logout [get,post]
func (c *ApiController) Logout() {
	// https://openid.net/specs/openid-connect-rpinitiated-1_0-final.html
	idTokenHint := c.GetString("id_token_hint")
	redirectUri := c.GetString("post_logout_redirect_uri")
	clientId := c.GetString("client_id")
	state := c.GetString("state")

	user := c.GetSessionUsername()

	var token *object.Token
	if idTokenHint != "" {
		var err error
		token, err = object.GetTokenByIdToken(idTokenHint)
		if err != nil {
			c.ResponseError(err.Error())
			return
		}
		// RPs still holding a hint issued before ID tokens were split from access tokens
		if token == nil {
			token, err = object.GetTokenByAccessToken(idTokenHint)
			if err != nil {
				c.ResponseError(err.Error())
				return
			}
		}
	}

	// a hint whose token is already gone (logged out before, or deleted) still ends the current session,
	// so that logging out twice is not an error
	if token == nil {
		// "id_token_hint" is only RECOMMENDED (not REQUIRED) by the OIDC RP-Initiated Logout
		// spec, so when it is absent we log the user out based on the current session. Some
		// clients (e.g. Gitea) only send "post_logout_redirect_uri" (optionally with
		// "client_id"), see: https://github.com/kumi-blocks/kagi/issues/5607
		// TODO https://github.com/kumi-blocks/kagi/pull/1494#discussion_r1095675265
		// Retrieve application and token before clearing the session. Prefer the application
		// bound to the session, and fall back to the "client_id" hint when available.
		application := c.GetSessionApplication()
		if application == nil && clientId != "" {
			app, err := object.GetApplicationByClientId(clientId)
			if err != nil {
				c.ResponseError(err.Error())
				return
			}
			application = app
		}

		if user == "" {
			// The session is already gone (expired, or ended from another tab), so there is
			// nothing to log out of, but the user agent still has to be sent back to the RP
			// instead of being left on a JSON response. "client_id" is what lets the redirect
			// URI be validated without an "id_token_hint".
			if redirectUri != "" && application != nil {
				c.redirectToPostLogout(application, redirectUri, state)
				return
			}
			c.ResponseOk()
			return
		}
		sessionToken := c.GetSessionToken()

		// Capture the Beego session id before ClearUserSession(): SessionRegenerateID()
		// replaces CruSession's id, so reading it afterwards would miss the id stored in the DB.
		beegoSessionId := c.Ctx.Input.CruSession.SessionID(context.Background())

		// Sent before deleteUserSession(), which expires the tokens that SendBackchannelLogout() looks up.
		// Only the applications signed in with this session are told, the user's other devices stay signed in.
		bcOwner, bcUsername := util.GetOwnerAndNameFromIdNoCheck(user)
		object.SendBackchannelLogout(bcOwner, bcUsername, beegoSessionId, c.Ctx.Request.Host)
		object.SendSamlLogout(bcOwner, bcUsername, []string{beegoSessionId}, c.Ctx.Request.Host)

		c.ClearUserSession()
		c.ClearTokenSession()

		if err := c.deleteUserSession(user, beegoSessionId); err != nil {
			c.ResponseError(err.Error())
			return
		}

		// Propagate logout to external Custom OAuth2 providers
		object.InvokeCustomProviderLogout(application, sessionToken)

		// "post_logout_redirect_uri" has been made optional, see: https://github.com/kumi-blocks/kagi/issues/2151
		if redirectUri != "" {
			c.redirectToPostLogout(application, redirectUri, state)
			return
		}

		if application == nil || application.Name == "app-built-in" || application.HomepageUrl == "" {
			c.ResponseOk(user)
			return
		}
		c.ResponseOk(user, application.HomepageUrl)
		return
	} else {
		application, err := object.GetApplication(util.GetId(token.Owner, token.Application))
		if err != nil {
			c.ResponseError(err.Error())
			return
		}
		if application == nil {
			c.ResponseError(fmt.Sprintf(c.T("auth:The application: %s does not exist"), token.Application))
			return
		}

		if user == "" {
			user = util.GetId(token.Organization, token.User)

			// RecordMessage() captured "recordUserId" from the session before this handler ran,
			// but RP-Initiated Logout may carry no session cookie. Overwrite it with the subject
			// resolved from "id_token_hint" so the audit record and webhook are not left with an
			// empty user and organization.
			c.Ctx.Input.SetParam("recordUserId", user)
		}

		// The session the token was minted under is ended even when the RP calls from its backend
		// without the browser's cookie, so that its other tokens and the browser sign-in go too
		if token.SessionId != "" {
			err = object.LogoutSession(token.Organization, token.User, token.SessionId, c.Ctx.Request.Host)
			if err != nil {
				c.ResponseError(err.Error())
				return
			}
		}

		_, err = object.ExpireToken(token)
		if err != nil {
			c.ResponseError(err.Error())
			return
		}

		// Capture the Beego session id before ClearUserSession(): SessionRegenerateID()
		// replaces CruSession's id, so reading it afterwards would miss the id stored in the DB.
		beegoSessionId := c.Ctx.Input.CruSession.SessionID(context.Background())

		if beegoSessionId != token.SessionId {
			// Sent before deleteUserSession(), which expires the tokens that SendBackchannelLogout() looks up
			cookieOwner, cookieUsername := util.GetOwnerAndNameFromIdNoCheck(user)
			object.SendBackchannelLogout(cookieOwner, cookieUsername, beegoSessionId, c.Ctx.Request.Host)
			object.SendSamlLogout(cookieOwner, cookieUsername, []string{beegoSessionId}, c.Ctx.Request.Host)
		}

		c.ClearUserSession()
		c.ClearTokenSession()

		// TODO https://github.com/kumi-blocks/kagi/pull/1494#discussion_r1095675265
		if err := c.deleteUserSession(user, beegoSessionId); err != nil {
			c.ResponseError(err.Error())
			return
		}

		// Propagate logout to external Custom OAuth2 providers
		object.InvokeCustomProviderLogout(application, token.AccessToken)

		// "post_logout_redirect_uri" has been made optional, see: https://github.com/kumi-blocks/kagi/issues/2151
		if redirectUri == "" {
			c.ResponseOk()
			return
		}
		c.redirectToPostLogout(application, redirectUri, state)
		return
	}
}

// redirectToPostLogout validates "post_logout_redirect_uri" against the application's allowed
// redirect URI list and redirects the user agent to it, appending "state" when present.
func (c *ApiController) redirectToPostLogout(application *object.Application, redirectUri string, state string) {
	if application == nil || !application.IsRedirectUriValid(redirectUri) {
		c.ResponseError(fmt.Sprintf(c.T("token:Redirect URI: %s doesn't exist in the allowed Redirect URI list"), redirectUri))
		return
	}

	redirectUrl := redirectUri
	if state != "" {
		if strings.Contains(redirectUri, "?") {
			redirectUrl = fmt.Sprintf("%s&state=%s", strings.TrimSuffix(redirectUri, "/"), url.QueryEscape(state))
		} else {
			redirectUrl = fmt.Sprintf("%s?state=%s", strings.TrimSuffix(redirectUri, "/"), url.QueryEscape(state))
		}
	}
	c.Ctx.Redirect(http.StatusFound, redirectUrl)
}

// GetAccount
// @Title GetAccount
// @Tag Account API
// @Description get the details of the current account
// @Param   managedAccounts query string false "Whether to include managed accounts"
// @Success 200 {object} controllers.Response The Response object
// @router /get-account [get]
func (c *ApiController) GetAccount() {
	var err error
	err = util.AppendWebConfigCookie(c.Ctx)
	if err != nil {
		logs.Error("AppendWebConfigCookie failed in GetAccount, error: %s", err)
	}

	user, ok := c.RequireSignedInUser()
	if !ok {
		return
	}

	isSigninPending, err := object.IsSigninPending(user)
	if err != nil {
		c.ResponseError(err.Error())
		return
	}

	// the browser extension reads the user's own managed accounts with their passwords here
	var ownManagedAccounts []object.ManagedAccount
	managedAccounts := c.Ctx.Input.Query("managedAccounts")
	if managedAccounts == "1" && !isSigninPending {
		user, err = object.ExtendManagedAccountsWithUser(user)
		if err != nil {
			c.ResponseError(err.Error())
			return
		}
		ownManagedAccounts = append(ownManagedAccounts, user.ManagedAccounts...)
	}

	err = object.ExtendUserWithRolesAndPermissions(user)
	if err != nil {
		c.ResponseError(err.Error())
		return
	}

	if user != nil {
		user.Permissions = object.GetMaskedPermissions(user.Permissions)
		user.Roles = object.GetMaskedRoles(user.Roles)
		user.MultiFactorAuths = object.GetAllMfaProps(user, true)
	}

	org, orgErr := object.GetOrganizationByUser(user)
	organization, err := object.GetMaskedOrganization(c.IsGlobalAdmin(), org, orgErr)
	if err != nil {
		c.ResponseError(err.Error())
		return
	}

	isAdminOrSelf := c.IsAdminOrSelf(user)
	u, err := object.GetMaskedUser(user, isAdminOrSelf)
	if err != nil {
		c.ResponseError(err.Error())
		return
	}
	if ownManagedAccounts != nil && u != nil {
		u.ManagedAccounts = ownManagedAccounts
	}

	if organization != nil && len(organization.CountryCodes) == 1 && u != nil && u.CountryCode == "" {
		u.CountryCode = organization.CountryCodes[0]
	}

	accessToken := ""
	if !isSigninPending {
		accessToken = c.GetSessionToken()
		if accessToken == "" {
			accessToken, err = object.GetAccessTokenByUser(user, c.Ctx.Request.Host)
			if err != nil {
				c.ResponseError(err.Error())
				return
			}
			c.SetSessionToken(accessToken)
		}
	}
	u.AccessToken = accessToken

	delegatedAdmin, err := object.GetDelegatedAdminInfo(user)
	if err != nil {
		c.ResponseError(err.Error())
		return
	}
	pendingAccessReviews, err := object.GetPendingReviewItemCount(user.Owner, user.Name)
	if err != nil {
		c.ResponseError(err.Error())
		return
	}

	resp := Response{
		Status: "ok",
		Sub:    user.Id,
		Name:   user.Name,
		Data:   u,
		Data2:  organization,
		Data3:  map[string]interface{}{"delegatedAdmin": delegatedAdmin, "pendingAccessReviews": pendingAccessReviews},
	}
	c.Data["json"] = resp
	c.ServeJSON()
}

// GetUserinfo
// UserInfo
// @Title UserInfo
// @Tag Account API
// @Description return user information according to OIDC standards
// @Success 200 {object} object.Userinfo The Response object
// @router /userinfo [get,post]
func (c *ApiController) GetUserinfo() {
	if c.GetSessionUsername() == "" {
		// RFC 6750 section 3.1: a request without an access token gets a challenge without an error code
		c.Ctx.Output.Header("WWW-Authenticate", "Bearer")
		c.Ctx.Output.SetStatus(http.StatusUnauthorized)
	}

	user, ok := c.RequireSignedInUser()
	if !ok {
		return
	}

	scope, aud := c.GetSessionOidc()
	host := c.Ctx.Request.Host

	userInfo, err := object.GetUserInfo(user, scope, aud, host)
	if err != nil {
		c.ResponseError(err.Error())
		return
	}

	c.Data["json"] = userInfo
	c.ServeJSON()
}

// GetUserinfo2
// LaravelResponse
// @Title UserInfo2
// @Tag Account API
// @Description return Laravel compatible user information according to OAuth 2.0
// @Success 200 {object} controllers.LaravelResponse The Response object
// @router /user [get]
func (c *ApiController) GetUserinfo2() {
	user, ok := c.RequireSignedInUser()
	if !ok {
		return
	}

	response := LaravelResponse{
		Id:              user.Id,
		Name:            user.Name,
		Email:           user.Email,
		EmailVerifiedAt: user.CreatedTime,
		CreatedAt:       user.CreatedTime,
		UpdatedAt:       user.UpdatedTime,
	}

	c.Data["json"] = response
	c.ServeJSON()
}

// GetCaptcha ...
// @Tag Login API
// @Title GetCaptcha
// @Description Get captcha provider information for an application
// @Param   applicationId     query string true  "The application id (owner/name)"
// @Param   isCurrentProvider query string false "Whether to get the current provider"
// @router /get-captcha [get]
// @Success 200 {object} object.Userinfo The Response object
func (c *ApiController) GetCaptcha() {
	applicationId := c.Ctx.Input.Query("applicationId")
	isCurrentProvider := c.Ctx.Input.Query("isCurrentProvider")

	// When isCurrentProvider == "true", the frontend passes a provider ID instead of an application ID.
	// In that case, skip application lookup and rule evaluation, and just return the provider config.
	shouldSkipCaptcha := false

	if isCurrentProvider != "true" {
		application, err := object.GetApplication(applicationId)
		if err != nil {
			c.ResponseError(err.Error())
			return
		}

		if application == nil {
			c.ResponseError(fmt.Sprintf(c.T("auth:The application: %s does not exist"), applicationId))
			return
		}

		// For Internet-Only rule, we can determine on the backend if CAPTCHA should be shown
		// For other rules (Dynamic, Always), we need to return the CAPTCHA config
		providerItem := object.GetCaptchaProviderItem(application)
		if providerItem != nil && providerItem.Rule == "Internet-Only" && !util.IsInternetIp(util.GetClientIpFromRequest(c.Ctx.Request)) {
			shouldSkipCaptcha = true
		}

		if shouldSkipCaptcha {
			c.ResponseOk(Captcha{Type: "none"})
			return
		}
	}
	captchaProvider, err := object.GetCaptchaProviderByApplication(applicationId, isCurrentProvider, c.GetAcceptLanguage())
	if err != nil {
		c.ResponseError(err.Error())
		return
	}

	if captchaProvider != nil {
		if captchaProvider.Type == "Default" {
			id, img, err := object.GetCaptcha()
			if err != nil {
				c.ResponseError(err.Error())
				return
			}

			c.ResponseOk(Captcha{Owner: captchaProvider.Owner, Name: captchaProvider.Name, Type: captchaProvider.Type, CaptchaId: id, CaptchaImage: img})
			return
		} else if captchaProvider.Type == "ALTCHA" {
			challengeUrl := "/api/get-altcha-challenge?id=" + url.QueryEscape(captchaProvider.GetId())
			if captchaProvider.Endpoint != "" {
				challengeUrl = captcha.GetAltchaChallengeUrl(captchaProvider.Endpoint, captchaProvider.ClientId)
			}
			c.ResponseOk(Captcha{
				Owner:        captchaProvider.Owner,
				Name:         captchaProvider.Name,
				Type:         captchaProvider.Type,
				ClientSecret: "***",
				ChallengeUrl: challengeUrl,
			})
			return
		} else if captchaProvider.Type != "" {
			c.ResponseOk(Captcha{
				Owner:         captchaProvider.Owner,
				Name:          captchaProvider.Name,
				Type:          captchaProvider.Type,
				SubType:       captchaProvider.SubType,
				ClientId:      captchaProvider.ClientId,
				ClientSecret:  "***",
				ClientId2:     captchaProvider.ClientId2,
				ClientSecret2: captchaProvider.ClientSecret2,
			})
			return
		}
	}

	c.ResponseOk(Captcha{Type: "none"})
}

func (c *ApiController) deleteUserSession(user string, beegoSessionId string) error {
	owner, username, err := util.GetOwnerAndNameFromIdWithError(user)
	if err != nil {
		return err
	}

	err = object.DeleteUserSessionId(owner, username, beegoSessionId)
	if err != nil {
		return err
	}

	util.LogInfo(c.Ctx, "API: [%s] logged out", user)
	return nil
}
