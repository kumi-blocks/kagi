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
import {Navigate, Route, Routes, useLocation, useNavigate} from "react-router-dom";
import {Loading} from "@/components/common/Loading";
import {useAccount} from "@/hooks/use-account";
import * as Auth from "@/auth/Auth";
import * as Conf from "@/Conf";
import * as Setting from "@/lib/setting";
import {AccountApplicationRoute, ServerLogin} from "./navigation";
import "./kumi.css";

const NotFoundPage = React.lazy(() => import("@/pages/NotFoundPage"));
const MfaSetupPage = React.lazy(() => import("./KumiMfaSetupPage"));
const LoginPage = React.lazy(() => import("@/pages/auth/LoginPage"));
const ForgetPage = React.lazy(() => import("@/pages/auth/ForgetPage"));
const UpdatePasswordPage = React.lazy(() => import("@/pages/auth/UpdatePasswordPage"));
const AuthCallback = React.lazy(() => import("@/pages/auth/AuthCallback"));
const CaptchaPage = React.lazy(() => import("@/pages/auth/CaptchaPage"));
const KumiHomePage = React.lazy(() => import("./KumiHomePage"));

Setting.initServerUrl();
Setting.initWebConfig();
Auth.initAuthWithConfig({
  serverUrl: Setting.ServerUrl,
  appName: Conf.DefaultApplication,
});

function useRequiredMfaRedirect() {
  const {account} = useAccount();
  const navigate = useNavigate();
  const location = useLocation();

  React.useEffect(() => {
    if (!account || location.pathname.startsWith("/mfa/setup")) {
      return;
    }
    if (!Setting.isRequiredEnableMfa(account, account.organization)) {
      return;
    }
    const mfaType = Setting.getMfaItemsByRules(account, account.organization, [Setting.MfaRuleRequired]).find(
      (item: any) => item.rule === Setting.MfaRuleRequired,
    )?.name;
    if (mfaType !== undefined) {
      navigate(`/mfa/setup?mfaType=${mfaType}`, {state: {from: "/login"}});
    }
  }, [account, navigate, location.pathname]);
}

function RequireAuth({children}: {children: React.ReactNode}) {
  const {account, loading} = useAccount();

  if (loading || account === undefined) {
    return <Loading className="min-h-screen" />;
  }
  if (account === null) {
    return <ServerLogin organization={localStorage.getItem("lastLoginOrg")} />;
  }
  if (account.needUpdatePassword) {
    return <AccountApplicationRoute prefix="/update-password" />;
  }
  return <>{children}</>;
}

export default function KumiApp() {
  useRequiredMfaRedirect();

  return (
    <React.Suspense fallback={<Loading className="min-h-screen" />}>
      <Routes>
        <Route path="/" element={<KumiHomePage />} />
        <Route path="/account" element={<Navigate to="/" replace />} />
        <Route path="/login" element={<ServerLogin />} />
        <Route path="/login/:owner" element={<LoginPage type="login" />} />
        <Route path="/login/oauth/authorize" element={<LoginPage type="code" />} />
        <Route path="/forget" element={<AccountApplicationRoute prefix="/forget" />} />
        <Route path="/forget/:applicationName" element={<ForgetPage />} />
        <Route path="/update-password" element={<AccountApplicationRoute prefix="/update-password" />} />
        <Route path="/update-password/:applicationName" element={<UpdatePasswordPage />} />
        <Route path="/callback" element={<AuthCallback />} />
        <Route path="/captcha" element={<CaptchaPage />} />
        <Route path="/mfa/setup" element={<RequireAuth><MfaSetupPage /></RequireAuth>} />
        <Route path="*" element={<NotFoundPage />} />
      </Routes>
    </React.Suspense>
  );
}
