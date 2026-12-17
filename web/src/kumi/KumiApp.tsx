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
import {useAccountHelmet} from "@/hooks/use-application-chrome";
import * as Auth from "@/auth/Auth";
import * as Conf from "@/Conf";
import * as Setting from "@/lib/setting";

const NotFoundPage = React.lazy(() => import("@/pages/NotFoundPage"));
const MfaSetupPage = React.lazy(() => import("@/pages/auth/MfaSetupPage"));
const LoginPage = React.lazy(() => import("@/pages/auth/LoginPage"));
const ForgetPage = React.lazy(() => import("@/pages/auth/ForgetPage"));
const UpdatePasswordPage = React.lazy(() => import("@/pages/auth/UpdatePasswordPage"));
const AuthCallback = React.lazy(() => import("@/pages/auth/AuthCallback"));
const ResultPage = React.lazy(() => import("@/pages/auth/ResultPage"));
const CaptchaPage = React.lazy(() => import("@/pages/auth/CaptchaPage"));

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
  const location = useLocation();

  if (loading || account === undefined) {
    return <Loading className="min-h-screen" />;
  }
  if (account === null) {
    const lastOrg = localStorage.getItem("lastLoginOrg");
    const to = lastOrg && lastOrg !== "built-in" ? `/login/${lastOrg}` : "/login";
    return <Navigate to={to} replace state={{from: location.pathname + location.search}} />;
  }
  if (account.needUpdatePassword) {
    return <Navigate to="/update-password" replace />;
  }
  return <>{children}</>;
}

export default function KumiApp() {
  const {account} = useAccount();
  useAccountHelmet(account);
  useRequiredMfaRedirect();

  return (
    <React.Suspense fallback={<Loading className="min-h-screen" />}>
      <Routes>
        <Route path="/login" element={<LoginPage type="login" />} />
        <Route path="/login/:owner" element={<LoginPage type="login" />} />
        <Route path="/login/oauth/authorize" element={<LoginPage type="code" />} />
        <Route path="/forget" element={<ForgetPage />} />
        <Route path="/forget/:applicationName" element={<ForgetPage />} />
        <Route path="/update-password" element={<UpdatePasswordPage />} />
        <Route path="/update-password/:applicationName" element={<UpdatePasswordPage />} />
        <Route path="/callback" element={<AuthCallback />} />
        <Route path="/captcha" element={<CaptchaPage />} />
        <Route path="/result" element={<ResultPage />} />
        <Route path="/result/:applicationName" element={<ResultPage />} />
        <Route path="/mfa/setup" element={<RequireAuth><MfaSetupPage /></RequireAuth>} />
        <Route path="*" element={<NotFoundPage />} />
      </Routes>
    </React.Suspense>
  );
}
