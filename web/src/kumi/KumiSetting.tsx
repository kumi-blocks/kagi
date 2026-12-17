// Copyright 2026 The Kumi Authors. All Rights Reserved.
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

import {KumiLogo, KumiLogoDark} from "./brand";

export * from "@/lib/setting";

export function getLogo(themes: string[]) {
  return themes.includes("dark") ? KumiLogoDark : KumiLogo;
}

export function getThemedLogo(logo: string | undefined | null, logoDark: string | undefined | null, themes: string[]) {
  if (!themes.includes("dark")) {
    return logo || KumiLogo;
  }
  return logoDark || logo || KumiLogoDark;
}

export function getLoginLink(application: any) {
  if (!application) {
    return null;
  }
  if (application.signinUrl) {
    return application.signinUrl + window.location.search;
  }
  return `/login/${encodeURIComponent(application.organization)}${window.location.search}`;
}
