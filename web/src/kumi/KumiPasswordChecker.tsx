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

import {Check, X} from "lucide-react";
import * as Upstream from "@/lib/password-checker";
import {cn} from "@/lib/utils";
import {readKumiText} from "./text";

const minLengthPrefix = "KumiMinLength:";

function splitOptions(options?: string[] | null): {minLength: number; rest: string[]} {
  let minLength = 0;
  const rest: string[] = [];
  for (const option of options ?? []) {
    if (option.startsWith(minLengthPrefix)) {
      minLength = Number(option.slice(minLengthPrefix.length)) || 0;
    } else {
      rest.push(option);
    }
  }
  return {minLength, rest};
}

function describeMinLength(minLength: number): string {
  return readKumiText("minLength").replace("{n}", String(minLength));
}

export function checkPasswordComplexity(password: string, options?: string[] | null): string {
  const {minLength, rest} = splitOptions(options);
  if (password?.length && password.length < minLength) {
    return describeMinLength(minLength);
  }
  return Upstream.checkPasswordComplexity(password, rest);
}

export function getPasswordPopoverOpen(password: string, options?: string[] | null): boolean {
  return password.length > 0 && checkPasswordComplexity(password, options) !== "";
}

export function PasswordRequirements({options, password, className}: {options?: string[] | null; password: string; className?: string}) {
  const {minLength, rest} = splitOptions(options);
  const ok = password.length >= minLength;
  return (
    <div className={cn("space-y-1 text-xs", className)}>
      {minLength > 0 ? (
        <div className={cn("flex items-start gap-1.5", ok ? "text-success" : "text-muted-foreground")}>
          {ok ? <Check className="mt-0.5 h-3.5 w-3.5 shrink-0" /> : <X className="mt-0.5 h-3.5 w-3.5 shrink-0 text-destructive" />}
          <span>{describeMinLength(minLength)}</span>
        </div>
      ) : null}
      <Upstream.PasswordRequirements options={rest} password={password} />
    </div>
  );
}
