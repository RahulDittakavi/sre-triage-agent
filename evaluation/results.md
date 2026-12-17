# Initial live evaluation

- **Date:** 2026-12-17
- **Mode:** Local Compose plus a temporary agent container; direct authenticated
  synthetic webhooks, not routed through Alertmanager.
- **Model:** `openai/gpt-oss-20b` through an OpenAI-compatible HTTPS endpoint.
- **Impact:** No service was stopped, no order was placed, and no notification
  was sent to Slack. The model received allowlisted alert fields and selected
  metric names/values only; it did not receive logs or runbook text.

## Scenarios

| Scenario | Prometheus evidence | Result |
| --- | --- | --- |
| `OrderProcessingServiceUnavailable` | `up{job="order-service"}` returned `1` | Treated as an alert/evidence mismatch. The current agent response says the scrape is healthy, flags a possibly recovered/stale alert, lists no unsupported causes, and links the runbook. This guard is deterministic and does not call the model. |
| `OrderCreateAvailabilityHighBurnPage` | The 5m, 1h, and 30d availability recordings had no samples in this low-traffic local run | Model returned that evidence was insufficient, listed no likely causes, and named the missing windows. This is the expected cautious response. |

## Findings and follow-up

- Initial provider requests needed an explicit `User-Agent` and JSON response
  mode. The agent now sets both and accepts only schema-validated JSON.
- Provider HTTP error logging includes a bounded, sanitized response body; a
  regression test verifies the API key is redacted.
- The healthy-target mismatch initially elicited speculative model causes.
  Added a deterministic guard and regression test so this case no longer calls
  the model or emits unsupported causes.
- The first batch of fixtures covers all eight known alert names and verifies
  their fixed evidence queries and runbook mappings. Live model quality has only
  been sampled with the scenarios above; run shadow mode longer and review
  human/agent agreement before considering Slack summaries.

No automatic remediation, Slack summary delivery, or production agent
deployment has been enabled.
