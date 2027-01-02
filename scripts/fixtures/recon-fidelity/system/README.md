# Ledgerly

Invoicing for small teams. A web app and API, a background worker, and an optional runner customers install on their own machines to sync invoices from on-premise accounting software.

## Architecture (overview)

All environments (production, staging, development) are deployed into one shared AWS account and separated by resource name prefix. Work is passed between the API and the worker over five SQS queues.

The edge is protected by WAF rules maintained in the `ledgerly/edge-rules` repository.
