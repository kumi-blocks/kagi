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
	"encoding/json"
	"fmt"
	"strings"

	"github.com/kumi-blocks/kagi/conf"
	"github.com/kumi-blocks/kagi/object"
	"github.com/kumi-blocks/kagi/util"
)

// GetEmailAndPhone
// @Title GetEmailAndPhone
// @Tag User API
// @Description get email and phone by username
// @Param   username    formData   string  true        "The username of the user"
// @Param   organization    formData   string  true        "The organization of the user"
// @Success 200 {object} controllers.Response The Response object
// @router /get-email-and-phone [get]
func (c *ApiController) GetEmailAndPhone() {
	organization := c.Ctx.Request.Form.Get("organization")
	username := c.Ctx.Request.Form.Get("username")

	enableErrorMask2 := conf.GetConfigBool("enableErrorMask2")
	if enableErrorMask2 {
		c.ResponseError("Error")
		return
	}

	user, err := object.GetUserByFields(organization, username)
	if err != nil {
		c.ResponseError(err.Error())
		return
	}

	if user == nil {
		c.ResponseError(fmt.Sprintf(c.T("general:The user: %s doesn't exist"), util.GetId(organization, username)))
		return
	}

	if user.Ldap != "" {
		c.ResponseError(c.T("user:LDAP is not part of Kagi"))
		return
	}

	respUser := object.User{Name: user.Name}
	var contentType string
	// object.GetUserByFields() looks the user up after trimming the input, lowering
	// the email and converting an E.164 phone to its national number, so the same
	// normalization is needed here. Otherwise an input like "Abc@abc.com" finds the
	// user but matches none of the cases below, and the response carries neither a
	// content type nor a destination to send the verification code to.
	username = strings.TrimSpace(username)
	nationalPhone, _ := util.ParseE164Phone(username)
	switch {
	case user.Email != "" && strings.EqualFold(username, user.Email):
		contentType = "email"
		respUser.Email = user.Email
	case user.Phone != "" && nationalPhone == user.Phone:
		contentType = "phone"
		respUser.Phone = user.Phone
	case strings.EqualFold(username, user.Name):
		contentType = "username"
		respUser.Email = util.GetMaskedEmail(user.Email)
		respUser.Phone = util.GetMaskedPhone(user.Phone)
	}

	c.ResponseOk(respUser, contentType)
}

// SetPassword
// @Title SetPassword
// @Tag Account API
// @Description set password
// @Param   userOwner   formData    string  true        "The owner of the user"
// @Param   userName   formData    string  true        "The name of the user"
// @Param   oldPassword   formData    string  true        "The old password of the user"
// @Param   newPassword   formData    string  true        "The new password of the user"
// @Success 200 {object} controllers.Response The Response object
// @router /set-password [post]
func (c *ApiController) SetPassword() {
	userOwner := c.Ctx.Request.Form.Get("userOwner")
	userName := c.Ctx.Request.Form.Get("userName")
	oldPassword := c.Ctx.Request.Form.Get("oldPassword")
	newPassword := c.Ctx.Request.Form.Get("newPassword")
	code := c.Ctx.Request.Form.Get("code")

	// if userOwner == "built-in" && userName == "admin" {
	//	c.ResponseError(c.T("auth:Unauthorized operation"))
	//	return
	// }

	userId := util.GetId(userOwner, userName)

	user, err := object.GetUser(userId)
	if err != nil {
		c.ResponseError(err.Error())
		return
	}
	if user == nil {
		c.ResponseError(fmt.Sprintf(c.T("general:The user: %s doesn't exist"), userId))
		return
	}

	// Get organization to check for password obfuscation settings
	organization, err := object.GetOrganizationByUser(user)
	if err != nil {
		c.ResponseError(err.Error())
		return
	}
	if organization == nil {
		c.ResponseError(fmt.Sprintf(c.T("auth:the organization: %s is not found"), user.Owner))
		return
	}

	// Deobfuscate passwords if organization has password obfuscator configured
	// Note: Deobfuscation is optional - if it fails, we treat the password as plain text
	// This allows SDKs and raw HTTP API calls to work without obfuscation support
	if organization.PasswordObfuscatorType != "" && organization.PasswordObfuscatorType != "Plain" {
		if oldPassword != "" {
			deobfuscatedOldPassword, deobfuscateErr := util.GetUnobfuscatedPassword(organization.PasswordObfuscatorType, organization.PasswordObfuscatorKey, oldPassword)
			if deobfuscateErr == nil {
				oldPassword = deobfuscatedOldPassword
			}
		}

		if newPassword != "" {
			deobfuscatedNewPassword, deobfuscateErr := util.GetUnobfuscatedPassword(organization.PasswordObfuscatorType, organization.PasswordObfuscatorKey, newPassword)
			if deobfuscateErr == nil {
				newPassword = deobfuscatedNewPassword
			}
		}
	}

	if strings.Contains(newPassword, " ") {
		c.ResponseError(c.T("user:New password cannot contain blank space."))
		return
	}

	scope := c.getDelegatedScope()
	isDelegatedAdmin := code == "" && scope.CanManageUser(user) && scope.Can(object.DelegatedActionPasswords)
	requestUserId := c.GetSessionUsername()
	if requestUserId == "" && code == "" {
		c.ResponseError(c.T("general:Please login first"), "Please login first")
		return
	} else if code == "" {
		if !isDelegatedAdmin {
			hasPermission, err := object.CheckUserPermission(requestUserId, userId, true, c.GetAcceptLanguage())
			if !hasPermission {
				c.ResponseError(err.Error())
				return
			}
		}
	} else {
		if code != c.GetSession("verifiedCode") {
			c.ResponseError(c.T("general:Missing parameter"))
			return
		}
		if userId != c.GetSession("verifiedUserId") {
			c.ResponseError(c.T("general:Wrong userId"))
			return
		}
	}

	targetUser, err := object.GetUser(userId)
	if targetUser == nil {
		c.ResponseError(fmt.Sprintf(c.T("general:The user: %s doesn't exist"), userId))
		return
	}
	if err != nil {
		c.ResponseError(err.Error())
		return
	}

	if user.Ldap != "" {
		c.ResponseError(c.T("user:LDAP is not part of Kagi"))
		return
	}

	isAdmin := c.IsAdmin() || isDelegatedAdmin
	if isAdmin {
		if oldPassword != "" {
			err = object.CheckPassword(targetUser, oldPassword, c.GetAcceptLanguage())
			if err != nil {
				c.ResponseError(err.Error())
				return
			}
		}
	} else if code == "" {
		if targetUser.Password != "" {
			err = object.CheckPassword(targetUser, oldPassword, c.GetAcceptLanguage())
			if err != nil {
				c.ResponseError(err.Error())
				return
			}
		}
	}

	msg := object.CheckPasswordComplexity(targetUser, newPassword, c.GetAcceptLanguage())
	if msg != "" {
		c.ResponseError(msg)
		return
	}

	msg, err = object.CheckPasswordReuse(targetUser, newPassword, organization, c.GetAcceptLanguage())
	if err != nil {
		c.ResponseError(err.Error())
		return
	}
	if msg != "" {
		c.ResponseError(msg)
		return
	}

	application, err := object.GetApplicationByUser(targetUser)
	if err != nil {
		c.ResponseError(err.Error())
		return
	}
	if application == nil {
		c.ResponseError(fmt.Sprintf(c.T("auth:the application for user %s is not found"), userId))
		return
	}

	clientIp := util.GetClientIpFromRequest(c.Ctx.Request)
	err = object.CheckEntryIp(clientIp, targetUser, application, organization, c.GetAcceptLanguage())
	if err != nil {
		c.ResponseError(err.Error())
		return
	}

	if code != "" {
		c.SetSession("verifiedCode", "")
		c.SetSession("verifiedUserId", "")
	}

	err = targetUser.AddPasswordHistory(organization)
	if err != nil {
		c.ResponseError(err.Error())
		return
	}

	targetUser.Password = newPassword
	targetUser.UpdateUserPassword(organization)
	targetUser.NeedUpdatePassword = false
	targetUser.LastChangePasswordTime = util.GetCurrentTime()

	columns := []string{"password", "password_salt", "need_update_password", "password_type", "last_change_password_time"}
	_, err = object.UpdateUser(userId, targetUser, append(columns, object.CompleteKumiTemporaryPassword(targetUser)...), false)
	if err != nil {
		c.ResponseError(err.Error())
		return
	}

	_, err = object.ExpireTokenByUser(targetUser.Owner, targetUser.Name)
	if err != nil {
		c.ResponseError(err.Error())
		return
	}

	err = object.DeleteOtherUserSessions(targetUser.Owner, targetUser.Name, c.getKeptSessionId(targetUser))
	if err != nil {
		c.ResponseError(err.Error())
		return
	}

	c.ResponseOk()
}

// getKeptSessionId returns the current session id when users change their own password, so that
// only that session survives the change, an admin changing someone else's password ends all of them
func (c *ApiController) getKeptSessionId(user *object.User) string {
	if c.GetSessionUsername() != user.GetId() {
		return ""
	}

	return c.Ctx.Input.CruSession.SessionID(context.Background())
}

// CheckUserPassword
// @Title CheckUserPassword
// @Description Check if user password is correct
// @Param   body body object.User true "User object with password to check"
// @router /check-user-password [post]
// @Tag User API
// @Success 200 {object} object.Userinfo The Response object
func (c *ApiController) CheckUserPassword() {
	var user object.User
	err := json.Unmarshal(c.Ctx.Input.RequestBody, &user)
	if err != nil {
		c.ResponseError(err.Error())
		return
	}

	/*
	 * Verified password with user as subject, if field ldap not empty,
	 * then `isPasswordWithLdapEnabled` is true
	 */
	_, err = object.CheckUserPassword(user.Owner, user.Name, user.Password, c.GetAcceptLanguage())
	if err != nil {
		c.ResponseError(err.Error())
	} else {
		c.ResponseOk()
	}
}
