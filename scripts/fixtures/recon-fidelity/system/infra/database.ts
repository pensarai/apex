import { Postgres, Vpc } from "./lib";

export const vpc = new Vpc("main", { privateSubnets: 2, publicSubnets: 2 });

// One database for all tenants; every tenant table has a tenant_id column. No row-level security.
export const db = new Postgres("ledger", {
  vpc,
  subnets: "private",
  publiclyAccessible: false,
});
