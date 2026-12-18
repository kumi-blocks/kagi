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

// FormFillProgram is a desktop (C/S) program whose sign-in window the desktop autofill client fills
type FormFillProgram struct {
	Name string `json:"name"`
	// the executable: a file name like "u8client.exe", or a full path where * matches anything, like
	// "C:\Program Files\UFIDA\*\u8client.exe"
	Path string `json:"path"`
	// the subject CN of the Authenticode certificate that the executable must be signed with, and its SHA-256, both
	// optional, so that another program with the same name doesn't get the password
	Publisher string `json:"publisher"`
	FileHash  string `json:"fileHash"`
	// regular expressions of the sign-in window's title and its window class, any window of the program when empty
	WindowTitle string `json:"windowTitle"`
	WindowClass string `json:"windowClass"`
	// the controls, like "id=txtUser", "name=Password;type=Edit" or "type=Edit;index=1", found automatically when empty
	UsernameControl string `json:"usernameControl"`
	PasswordControl string `json:"passwordControl"`
	SubmitControl   string `json:"submitControl"`
	// "" fills the controls (UI Automation, then Win32 messages), "Keyboard" types the key sequence into the window
	// for the programs whose controls can't be seen, like the self-drawn ones
	FillMethod  string `json:"fillMethod"`
	KeySequence string `json:"keySequence"`
	// how the client starts the program from its menu or the portal, the arguments may have {username} and {password}
	// for the programs that take the account in their command line
	LaunchPath string `json:"launchPath"`
	LaunchArgs string `json:"launchArgs"`
}
