import { db, documents, mailer, queues, renderPdf } from "./deps";

export async function onInvoiceRender(msg: {
  tenantId: string;
  invoiceId: string;
}) {
  const invoice = await db.invoice(msg.invoiceId);
  await documents.put(
    `${msg.tenantId}/${msg.invoiceId}.pdf`,
    await renderPdf(invoice),
  );
  await queues.invoiceEmail.send(msg);
}

export async function onInvoiceEmail(msg: {
  tenantId: string;
  invoiceId: string;
}) {
  const invoice = await db.invoice(msg.invoiceId);
  await mailer.send(
    invoice.customerEmail,
    `${msg.tenantId}/${msg.invoiceId}.pdf`,
  );
}

// The key comes from the message; the worker does not check it starts with the tenant's prefix.
export async function onLedgerImport(msg: { tenantId: string; key: string }) {
  const rows = parseCsv(await documents.get(msg.key));
  await db.importLedger(msg.tenantId, rows);
}

// Fetches whatever URL the tenant registered, from inside the VPC.
export async function onWebhookDelivery(msg: { url: string; body: unknown }) {
  await fetch(msg.url, { method: "POST", body: JSON.stringify(msg.body) });
}

declare function parseCsv(data: Uint8Array): unknown[];
