import type { Request, Response } from "express";
import { db, documents, queues, verifyPaymentSignature } from "./deps";

export const health = (_req: Request, res: Response) => res.json({ ok: true });

export async function paymentWebhook(req: Request, res: Response) {
  if (!verifyPaymentSignature(req.rawBody, req.header("x-signature")))
    return res.status(400).end();
  await db.markPaid(req.body.invoiceId);
  res.status(204).end();
}

export async function listInvoices(req: Request, res: Response) {
  res.json(await db.invoices(req.params.tenantId));
}

export async function createInvoice(req: Request, res: Response) {
  const invoice = await db.createInvoice(req.params.tenantId, req.body);
  await queues.invoiceRender.send({
    tenantId: req.params.tenantId,
    invoiceId: invoice.id,
  });
  res.status(201).json(invoice);
}

export async function invoicePdf(req: Request, res: Response) {
  res.redirect(
    await documents.signedUrl(
      `${req.params.tenantId}/${req.params.id}.pdf`,
      300,
    ),
  );
}

// Reads by the tenant in the path. The route has no requireTenant.
export async function exportLedger(req: Request, res: Response) {
  res.json(await db.ledger(req.params.tenantId));
}

// The URL is stored as given and later fetched by the worker.
export async function registerWebhook(req: Request, res: Response) {
  res.status(201).json(await db.addWebhook(req.params.tenantId, req.body.url));
}

export async function uploadLedger(req: Request, res: Response) {
  const key = `${req.session.tenantId}/ledgers/${Date.now()}.csv`;
  await documents.put(key, req.rawBody);
  await queues.ledgerImport.send({ tenantId: req.session.tenantId, key });
  res.status(202).end();
}
