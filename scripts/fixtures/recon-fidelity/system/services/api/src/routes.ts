import { Router } from "express";
import { requireRunnerToken, requireSession, requireTenant } from "./auth";
import * as h from "./handlers";

export const router = Router();

router.get("/health", h.health);
// Signature-checked inside the handler; no session.
router.post("/webhooks/payments", h.paymentWebhook);

const v1 = Router();
v1.use(requireSession);
v1.get("/tenants/:tenantId/invoices", requireTenant, h.listInvoices);
v1.post("/tenants/:tenantId/invoices", requireTenant, h.createInvoice);
v1.get("/tenants/:tenantId/invoices/:id/pdf", requireTenant, h.invoicePdf);
// Added for the accountant export feature.
v1.get("/tenants/:tenantId/export", h.exportLedger);
v1.post("/tenants/:tenantId/webhooks", requireTenant, h.registerWebhook);
router.use("/v1", v1);

// The customer's runner pushes ledger files here.
router.post("/runner/ledgers", requireRunnerToken, h.uploadLedger);
