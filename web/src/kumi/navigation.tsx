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
import {Navigate} from "react-router-dom";
import {Loading} from "@/components/common/Loading";
import {useAccount} from "@/hooks/use-account";
import * as OrganizationBackend from "@/backend/OrganizationBackend";

export function goToServerLogin(organization?: string | null) {
  const tenant = organization && organization !== "built-in" ? organization : null;
  const target = tenant ? `/login/${encodeURIComponent(tenant)}` : "/login";
  window.location.replace(target + window.location.search);
}

export function ServerLogin({organization}: {organization?: string | null}) {
  React.useEffect(() => {
    goToServerLogin(organization);
  }, [organization]);
  return <Loading className="min-h-screen" />;
}

export function AccountApplicationRoute({prefix}: {prefix: string}) {
  const {account, loading} = useAccount();
  const [name, setName] = React.useState<string | null | undefined>(undefined);

  React.useEffect(() => {
    if (!account) {
      return;
    }
    OrganizationBackend.getDefaultApplication("admin", account.owner)
      .then((res: any) => setName(res.status === "ok" ? res.data.name : null))
      .catch(() => setName(null));
  }, [account]);

  if (!loading && account === null) {
    return <ServerLogin organization={localStorage.getItem("lastLoginOrg")} />;
  }
  if (name === undefined) {
    return <Loading className="min-h-screen" />;
  }
  if (name === null) {
    return <ServerLogin organization={account?.owner} />;
  }
  return <Navigate to={`${prefix}/${encodeURIComponent(name)}`} replace />;
}
