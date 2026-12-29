import { Queue } from "./lib";

const dlq = (name: string) => new Queue(`${name}-dlq`, { retentionDays: 14 });
const withDlq = (name: string) =>
  new Queue(name, { deadLetter: dlq(name), maxReceives: 5 });

export const invoiceRender = withDlq("invoice-render");
export const invoiceEmail = withDlq("invoice-email");
export const ledgerImport = withDlq("ledger-import");
// No dead-letter queue: a webhook that fails five times is dropped.
export const webhookDelivery = new Queue("webhook-delivery", {
  maxReceives: 5,
});
