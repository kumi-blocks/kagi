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
import {Loading} from "@/components/common/Loading";
import {useAccount} from "@/hooks/use-account";
import {useIsDark} from "@/hooks/use-theme";
import * as OrganizationBackend from "@/backend/OrganizationBackend";
import MfaSetupPage from "@/pages/auth/MfaSetupPage";
import {useApplicationHelmet} from "./KumiApplicationChrome";
import {getThemedLogo} from "./KumiSetting";
import {useApplicationTheme} from "@/hooks/use-application-chrome";

export default function KumiMfaSetupPage() {
  const {account} = useAccount();
  const isDark = useIsDark();
  const [application, setApplication] = React.useState<any>(undefined);

  React.useEffect(() => {
    if (!account) {
      return;
    }
    OrganizationBackend.getDefaultApplication("admin", account.owner)
      .then((res: any) => setApplication(res.status === "ok" ? res.data : null))
      .catch(() => setApplication(null));
  }, [account]);

  useApplicationTheme(application ?? undefined);
  useApplicationHelmet(application);

  if (application === undefined) {
    return <Loading className="min-h-screen" />;
  }

  const logo = getThemedLogo(application?.logo, application?.logoDark, [isDark ? "dark" : "light"]);
  return (
    <div className="min-h-screen bg-muted/40 px-4 dark:bg-background">
      <div className="flex justify-center pt-8">
        <img src={logo} alt={application?.title || "Kumi"} className="h-auto max-h-16 w-auto max-w-[185px] object-contain" />
      </div>
      <MfaSetupPage />
    </div>
  );
}
