// One AWS account per long-lived stage. Pull-request stages deploy into the development account.
export const ACCOUNTS = {
  production: "111111111111",
  staging: "222222222222",
  development: "333333333333",
} as const;

export function accountFor(stage: string): string {
  if (stage === "production") return ACCOUNTS.production;
  if (stage === "staging") return ACCOUNTS.staging;
  return ACCOUNTS.development;
}

/** Fails a deploy that is signed in to the wrong account for its stage. */
export function assertAccount(stage: string, callerAccount: string): void {
  if (accountFor(stage) !== callerAccount)
    throw new Error(`stage ${stage} must deploy to ${accountFor(stage)}`);
}
