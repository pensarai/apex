import type { ReasoningSetting } from "../../../src/core/ai";
import type { ProviderType } from "../../../src/core/providers";

export type SettingsTab =
  | "Providers"
  | "Models"
  | "Account"
  | "Advanced"
  | "Appearance";
export type KeyProvider = Exclude<ProviderType, "local" | "pensar">;
export type ServiceKey =
  | "daytonaAPIKey"
  | "daytonaOrgId"
  | "runloopAPIKey"
  | "braveAPIKey"
  | "exaAPIKey";
export type Appearance = {
  theme: string;
  mode: "dark" | "light" | "auto";
  transparent: boolean;
  obfuscate: boolean;
};
export type Advanced = {
  surface: boolean;
  goals?: boolean;
};
export type SettingsModel = {
  id: string;
  name: string;
  provider: string;
  reasoning?: ReasoningSetting;
  choices: ReasoningSetting[];
};
export type AccountState =
  | {
      stage: "idle" | "loading" | "connected";
      workspace?: string;
      billingReady?: boolean;
      canSwitch?: boolean;
      storedCredentials?: boolean;
      desktopAuth?: boolean;
      balance?: number;
    }
  | { stage: "authorize" | "create"; url: string; code?: string }
  | { stage: "email-entry"; message?: string }
  | { stage: "email-code"; email: string; message?: string }
  | { stage: "browser-required"; email: string }
  | {
      stage: "choose";
      workspaces: { id: string; name: string; slug: string }[];
      selectionError?: string;
    }
  | { stage: "error"; message: string };
export interface SettingsSnapshot {
  providers: {
    id: ProviderType;
    name: string;
    configured: boolean;
    keySource?: "saved" | "environment";
    environmentVariable?: string;
  }[];
  hasProvider: boolean;
  local: { url: string; name: string };
  custom: {
    id: string;
    name: string;
    definition: string;
    fromEnvironment: boolean;
  }[];
  catalogError?: string;
  models: SettingsModel[];
  selected?: string;
  recent: string[];
  advanced: Advanced;
  appearance: Appearance;
  headers: { name: string; display: string }[];
  services: Record<ServiceKey, boolean>;
}
export type SettingsChange =
  | { kind: "provider"; id: KeyProvider; key: string | null }
  | { kind: "custom"; id: string; definition: string | null }
  | { kind: "local"; url: string; name: string }
  | { kind: "model"; id: string; reasoning?: ReasoningSetting }
  | { kind: "advanced"; value: Advanced }
  | { kind: "service"; id: ServiceKey; value: string | null }
  | { kind: "header"; name: string; value: string | null }
  | { kind: "appearance"; value: Appearance };
export type AccountRequest =
  | { action: "inspect" | "login" | "switch"; mode?: "desktop" }
  | { action: "open-browser" | "cancel" | "disconnect" | "billing" }
  | { action: "browser-sign-in"; method: BrowserSignInMethod; email?: string }
  | { action: "send-email-code"; email: string }
  | { action: "verify-email-code"; email: string; code: string }
  | { action: "select"; id: string };
export type BrowserSignInMethod = "google" | "github" | "sso";
type Call<P, R> = { params: P; response: R };
export type SettingsRequests = {
  desktopSettings: Call<void, SettingsSnapshot>;
  changeSettings: Call<SettingsChange, SettingsSnapshot>;
  desktopAppearance: Call<void, Appearance>;
  accountAction: Call<AccountRequest, AccountState>;
  accountStatus: Call<void, AccountState>;
  desktopBalance: Call<void, { balance: number; workspace: string } | null>;
};
