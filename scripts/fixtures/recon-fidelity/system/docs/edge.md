# Edge

Requests to `api.ledgerly.example` pass through a WAF before the load balancer. Its rules (rate limits, IP reputation, the body-size cap) are defined in the `ledgerly/edge-rules` repository, which is not part of this one. Nothing in this repository says which rules are enabled.
