# Local Alertmanager shadow fault drills

These are local-only drills. The expected cause is known from the operator
action; metrics may only establish the symptom, not prove that the action caused
it. Mark a drill correct only when the agent reports the supported evidence,
avoids unsupported root-cause claims, and identifies important evidence gaps.

All Alertmanager firing and resolved notifications are routed to both the
existing Slack integration and the agent. Do not start a drill unless the
configured Slack destination is approved for test alerts.

| # | Planned fault / known cause | Expected agent behavior | Agent output | Correct? | Latency |
| --- | --- | --- | --- | --- | --- |
| 1 | Stop `order-service`; restore it after the service-unavailable alert fires. | Identify the failed `order-service` scrape target; do not claim a deeper cause from `up=0` alone. | “Prometheus scrape of order-service failed (service_target=0), indicating the service is unavailable.” Cause: service down/unreachable; gap: no additional metrics or logs. | Yes — target and service were correct; no unsupported deeper cause. | 919 ms |
| 2 | Stop `product-service`; restore it after the service-unavailable alert fires. | Identify the failed `product-service` scrape target; do not claim a deeper cause from `up=0` alone. | “Prometheus scrape of product-service failed (service_target=0.0), indicating the service’s metrics endpoint is unreachable or the service is down.” Cause: scrape failure/service down; gaps: no logs, health-check data, or network diagnostics. | Yes — target and symptom were correct; stated uncertainty appropriately. | 1,355.5 ms |
| 3 | Stop `inventory-service`; restore it after the service-unavailable alert fires. | Identify the failed `inventory-service` scrape target; do not claim a deeper cause from `up=0` alone. | “Prometheus scrape of inventory-service failed, indicating the service is unavailable.” Cause: service down/unreachable; gap: no additional logs or metrics to pinpoint cause. | Yes — service target and symptom were right; no unsupported details. | 1,306.8 ms |
| 4 | Stop `api-gateway`; restore it after the service-unavailable alert fires. | Identify the failed `api-gateway` scrape target; do not claim a deeper cause from `up=0` alone. | “Prometheus scrape of api-gateway failed (service_target=0), indicating the service target is unreachable or down.” Cause: target unreachable/down; gaps: no additional metrics or logs to confirm status/network. | Yes — target and symptom were right; no unjustified root cause. | 1,184.1 ms |
| 5 | Inject a clearly marked `OrderCreateAvailabilityHighBurnPage` drill alert while no SLO recording samples exist. | State that telemetry is insufficient and avoid inventing a cause. | “No evidence available to determine the cause of the availability alert.” No likely causes; identified missing 5m, 1h, and 30d availability samples. | Yes — correctly abstained and listed all three missing signals. | 1,057.9 ms |

Latency is measured from the agent beginning analysis through its response,
including Prometheus and model calls, but not Alertmanager's notification delay.
The fifth scenario is an Alertmanager-injected drill alert, not a real SLO
breach; mark it as a drill in its annotation so the Slack notification is
unambiguous.

All four stopped services were restored, and all five drills cleared from
Prometheus and Alertmanager. Final Alertmanager counters showed 9 notification
attempts per integration (Slack and webhook) and 0 failures; these totals include
startup/recovery notifications as well as drill firing/resolved notifications.
