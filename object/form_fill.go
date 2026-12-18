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

// FormFill is how the browser extension signs users into a legacy system that has no SSO, by filling its sign-in
// form with the user's managed account of the application
type FormFill struct {
	Enabled bool `json:"enabled"`
	// the sign-in pages, e.g. "https://oa.example.com/login*", "*.example.com/login" or "http://10.0.0.8:8080/"
	Urls []string `json:"urls"`
	// CSS selectors of the form fields, found automatically when empty
	UsernameSelector string `json:"usernameSelector"`
	PasswordSelector string `json:"passwordSelector"`
	SubmitSelector   string `json:"submitSelector"`
	AutoSubmit       bool   `json:"autoSubmit"`
	// whether users may save the account they sign in with by hand, so that it is filled the next time
	AllowSave bool `json:"allowSave"`
	// the desktop (C/S) programs whose sign-in windows the desktop autofill client fills
	Programs []*FormFillProgram `json:"programs"`
	// whether the browser extension reads the image captcha of the sign-in page (on the user's computer), the CSS
	// selectors of the captcha input and picture (found automatically when empty), and its characters: "" (digits
	// when the page says so, else letters and digits), "Digits", "Alphanumeric" or "Any"
	Captcha              bool   `json:"captcha"`
	CaptchaSelector      string `json:"captchaSelector"`
	CaptchaImageSelector string `json:"captchaImageSelector"`
	CaptchaCharset       string `json:"captchaCharset"`
}

// FormFillSite is an application whose sign-in form the extension fills for the current user, without the passwords
type FormFillSite struct {
	Application      string   `json:"application"`
	DisplayName      string   `json:"displayName"`
	Logo             string   `json:"logo"`
	Urls             []string `json:"urls"`
	UsernameSelector string   `json:"usernameSelector"`
	PasswordSelector string   `json:"passwordSelector"`
	SubmitSelector   string   `json:"submitSelector"`
	AutoSubmit       bool     `json:"autoSubmit"`
	AllowSave        bool     `json:"allowSave"`
	// the desktop programs, which have no secrets in them either
	Programs             []*FormFillProgram `json:"programs"`
	Captcha              bool               `json:"captcha"`
	CaptchaSelector      string             `json:"captchaSelector"`
	CaptchaImageSelector string             `json:"captchaImageSelector"`
	CaptchaCharset       string             `json:"captchaCharset"`
	// the usernames of the user's managed accounts of the application
	Accounts []string `json:"accounts"`
}

type FormFillAccount struct {
	Application string `json:"application"`
	Username    string `json:"username"`
	Password    string `json:"password"`
}

// FormFillTarget is where a client is about to fill a sign-in form: a web page, or a window of a desktop program
type FormFillTarget struct {
	Url string
	// the full path of the program's executable, and the sign-in window's title
	Program   string
	Title     string
	Publisher string
	FileHash  string
	// the client is starting the program with the account in its command line, there is no window yet
	Launch bool
}

// keepMaskedAccountSecrets keeps the passwords of the managed accounts that come back masked from the console, matched
// by the account, or by the row when only the username was changed
func keepMaskedAccountSecrets(user *User, oldUser *User) {
	for i := range user.ManagedAccounts {
		account := &user.ManagedAccounts[i]
		if account.Password != "***" {
			continue
		}
		account.Password = ""
		for _, oldAccount := range oldUser.ManagedAccounts {
			if oldAccount.Application == account.Application && oldAccount.Username == account.Username {
				account.Password = oldAccount.Password
				break
			}
		}
		if account.Password == "" && i < len(oldUser.ManagedAccounts) && oldUser.ManagedAccounts[i].Application == account.Application {
			account.Password = oldUser.ManagedAccounts[i].Password
		}
	}
	for i := range user.MfaAccounts {
		account := &user.MfaAccounts[i]
		if account.SecretKey != "***" {
			continue
		}
		account.SecretKey = ""
		for _, oldAccount := range oldUser.MfaAccounts {
			if oldAccount.AccountName == account.AccountName && oldAccount.Issuer == account.Issuer {
				account.SecretKey = oldAccount.SecretKey
				break
			}
		}
	}
}
