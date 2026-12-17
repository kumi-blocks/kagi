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

import * as React from "react";
import {KumiFavicon, KumiName} from "./brand";

export * from "@/hooks/use-application-chrome";

function setFavicon(href: string) {
  let link = document.querySelector<HTMLLinkElement>("link[rel='icon']");
  if (!link) {
    link = document.createElement("link");
    link.rel = "icon";
    document.head.appendChild(link);
  }
  link.href = href;
}

export function useApplicationHelmet(application: any) {
  const title = application?.title || KumiName;
  const favicon = application?.favicon || KumiFavicon;
  const loaded = application !== undefined && application !== null;

  React.useEffect(() => {
    if (!loaded) {
      return;
    }
    document.title = title;
    setFavicon(favicon);
  }, [loaded, title, favicon]);
}
