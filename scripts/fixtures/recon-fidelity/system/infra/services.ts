import { db, vpc } from "./database";
import { Function, Service } from "./lib";
import * as queues from "./queues";
import { documents, publicAssets } from "./storage";

// Public HTTPS API behind the load balancer.
export const billingApi = new Service("billing-api", {
  vpc,
  public: true,
  domain: "api.ledgerly.example",
  link: [
    db,
    documents,
    queues.invoiceRender,
    queues.ledgerImport,
    queues.webhookDelivery,
  ],
});

// Staff-only API. Reachable only from the VPN CIDR.
export const adminApi = new Service("admin-api", {
  vpc,
  public: false,
  allowCidrs: ["10.8.0.0/16"],
  link: [db],
});

export const adminWeb = new Service("admin-web", {
  vpc,
  public: false,
  allowCidrs: ["10.8.0.0/16"],
  link: [adminApi],
});

// Consumes every queue. Not reachable from the network.
export const billingWorker = new Function("billing-worker", {
  vpc,
  subscribe: [
    queues.invoiceRender,
    queues.invoiceEmail,
    queues.ledgerImport,
    queues.webhookDelivery,
  ],
  link: [db, documents, publicAssets, queues.invoiceEmail],
  // Sends mail through the vendor's API with a shared key.
  secrets: ["MAILER_API_KEY"],
});
