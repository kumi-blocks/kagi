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

import i18next from "i18next";

const texts = {
  signedInAs: {en: "You are signed in as", pt: "Você entrou como"},
  closeHint: {en: "You can close this page or go back to the application.", pt: "Você pode fechar esta página ou voltar ao aplicativo."},
  changePassword: {en: "Change password", pt: "Trocar senha"},
  setUpMfa: {en: "Set up two-factor authentication", pt: "Configurar a verificação em duas etapas"},
  signOut: {en: "Sign out", pt: "Sair"},
  minLength: {en: "The password must have at least {n} characters", pt: "A senha deve ter pelo menos {n} caracteres"},
};

export function readKumiText(key: keyof typeof texts): string {
  return (i18next.language ?? "").startsWith("pt") ? texts[key].pt : texts[key].en;
}
