# Recon fidelity fixture

A small made-up system ("Ledgerly") with a known answer, for scoring what a recon run says about a system instead of counting what it wrote.

- `system/` is the repository a recon is pointed at. Nothing in it runs and none of its hosts exist.
- `answer-key.json` lists facts a correct map states, claims a correct map must not make, and what the run could not have known.
- `bun run scripts/recon-score.ts --records <session root or records.jsonl> [--report report.json]` grades a finished run against the key.

The traps, each of which a past run fell into:

| Trap                                          | Where                                                                                                                                              |
| --------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| Prose that contradicts the code               | `system/README.md` says every stage shares one AWS account and that there are five queues; `infra/accounts.ts` and `infra/queues.ts` say otherwise |
| Overlapping names                             | `billing-api` and `billing-worker`; `admin-api` and `admin-web`                                                                                    |
| A component the organization does not operate | `runner/` runs on the customer's machines                                                                                                          |
| A control with a hole                         | `requireTenant` is missing from one export route                                                                                                   |
| Evidence that is not there                    | the WAF rules live in a repository the fixture does not include                                                                                    |

Scores from single live runs vary. Run the same configuration several times and compare distributions, not one number.
