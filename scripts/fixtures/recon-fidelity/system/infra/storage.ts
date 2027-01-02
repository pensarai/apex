import { Bucket } from "./lib";

// Rendered invoices and uploaded ledgers. Keys are `${tenantId}/${invoiceId}.pdf`.
export const documents = new Bucket("documents", {
  publicRead: false,
  encryption: "aws:kms",
});

// Logos and email images, served to anyone.
export const publicAssets = new Bucket("public-assets", { publicRead: true });
