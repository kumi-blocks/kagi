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
import {Link} from "react-router-dom";
import {AuthLayout} from "@/components/auth/AuthLayout";
import {Loading} from "@/components/common/Loading";
import {Button} from "@/components/ui/button";
import {useAccount} from "@/hooks/use-account";
import {useLogout} from "@/hooks/use-logout";
import * as OrganizationBackend from "@/backend/OrganizationBackend";
import {goToServerLogin} from "./navigation";
import {readKumiText} from "./text";

export default function KumiHomePage() {
  const {account, loading} = useAccount();
  const logout = useLogout();
  const [application, setApplication] = React.useState<any>(undefined);

  React.useEffect(() => {
    if (!account) {
      return;
    }
    OrganizationBackend.getDefaultApplication("admin", account.owner)
      .then((res: any) => setApplication(res.status === "ok" ? res.data : null))
      .catch(() => setApplication(null));
  }, [account]);

  React.useEffect(() => {
    if (!loading && account === null) {
      goToServerLogin(localStorage.getItem("lastLoginOrg"));
    }
  }, [account, loading]);

  if (!account || application === undefined) {
    return <Loading className="min-h-screen" />;
  }

  const hasMfa = (account.multiFactorAuths ?? []).some((mfa: any) => mfa.enabled);

  return (
    <AuthLayout application={application}>
      <div className="space-y-4 text-center" data-testid="kumi-home">
        <p className="text-sm text-muted-foreground">{readKumiText("signedInAs")}</p>
        <p className="text-lg font-semibold">{account.displayName || account.name}</p>
        <p className="text-sm text-muted-foreground">{readKumiText("closeHint")}</p>
        <Button asChild variant="outline" className="w-full">
          <Link data-testid="kumi-change-password" onClick={() => sessionStorage.removeItem("signinUrl")} to={`/update-password/${encodeURIComponent(application?.name ?? "")}`}>{readKumiText("changePassword")}</Link>
        </Button>
        {!hasMfa && (
          <Button asChild variant="outline" className="w-full">
            <Link data-testid="kumi-set-up-mfa" to="/mfa/setup?mfaType=app" state={{from: "/"}}>{readKumiText("setUpMfa")}</Link>
          </Button>
        )}
        <Button className="w-full" data-testid="kumi-sign-out" onClick={logout}>
          {readKumiText("signOut")}
        </Button>
      </div>
    </AuthLayout>
  );
}
