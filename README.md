# SRE Triage Agent

A standalone, read-only alert triage service for the
[Order Processing Platform](https://github.com/RahulDittakavi/OrderProcessingPlatform).
It accepts Alertmanager webhooks, queries a fixed allowlist of Prometheus
expressions, retrieves the corresponding runbook section from
[`opp-sre`](https://github.com/RahulDittakavi/opp-sre), and asks a configured
OpenAI-compatible model for an evidence-based summary.

## Safety boundaries

- `AGENT_MODE` must be `shadow`; other modes are rejected at startup.
- The service has no shell, Docker, Kubernetes, AWS, database, or write tools.
- PromQL comes only from the alert-name allowlist in `src/triage_agent.py`.
  The caller cannot submit queries.
- Alert annotations and arbitrary labels are not forwarded to the model.
- Only allowlisted alert fields, selected metric names, and numeric Prometheus
  samples are sent to the hosted model. Runbook text and PromQL expressions
  stay local; runbook guidance is returned separately for a human.
- The service does not send Slack messages, restart services, or make changes.
  In shadow mode it returns the report to the webhook caller and logs a
  bounded summary, supported causes, evidence gaps, and runbook reference for
  human comparison. It does not log the request body or runbook text.
- Duplicate firing alerts are deduplicated for one hour to limit repeated model
  calls when Alertmanager retries or repeats notifications.
- Protect the webhook with a random bearer token. Keep model credentials and
  the webhook token in an untracked secret store, never in Git.

Alert fields and metric data are treated as data, not instructions. The model
is explicitly told not to follow instructions embedded in those values. Model
output is schema-checked before returning.

## Local development

Requirements: Python 3.12 or newer and access to a Prometheus server, the
`opp-sre` checkout, and an OpenAI-compatible HTTPS endpoint.

```bash
cp .env.example .env
# Set OPENAI_API_KEY and replace AGENT_BEARER_TOKEN in .env.
set -a
. ./.env
set +a
PYTHONPATH=src python -m triage_agent
```

By default the service listens on port 8088. `GET /healthz` is an unauthenticated
liveness endpoint. `POST /api/v1/alerts` requires
`Authorization: Bearer $AGENT_BEARER_TOKEN` and accepts the standard
Alertmanager JSON webhook envelope. It processes firing alerts from the
supported alert set; resolved and unsupported alerts are acknowledged without
calling Prometheus or the model.

For local endpoint testing, send the service-outage fixture:

```bash
curl --fail-with-body http://localhost:8088/api/v1/alerts \
  -H "Authorization: Bearer $AGENT_BEARER_TOKEN" \
  -H 'Content-Type: application/json' \
  --data-binary @evaluation/order-service-unavailable.json
```

## Configuration

| Variable | Required | Purpose |
| --- | --- | --- |
| `AGENT_MODE` | Yes | Must be `shadow`; the service refuses other modes. |
| `AGENT_BEARER_TOKEN` | Yes | Shared secret for Alertmanager webhook authentication. |
| `PROMETHEUS_URL` | Yes | Prometheus base URL reachable by the agent. |
| `OPP_SRE_REPO_DIR` | Yes | Read-only local checkout of `opp-sre`, containing `runbooks.md`. |
| `OPENAI_BASE_URL` | Yes | HTTPS base URL for an OpenAI-compatible API, ending in `/v1` or equivalent. |
| `OPENAI_MODEL` | Yes | Model identifier supported by that endpoint. |
| `OPENAI_API_KEY` | Yes | Provider credential; never commit it. |
| `PORT` | No | HTTP listen port; defaults to `8088`. |

Use a provider account and deployment whose data-handling terms are acceptable
for the alert labels and metric summaries sent to it. Do not send logs,
customer data, credentials, or raw request payloads.

## Run tests

The unit tests use mocked Prometheus/model clients and do not require network
access or credentials:

```bash
python3 -m unittest discover -s tests -v
```

Known alert fixtures are in `evaluation/cases.json`; the service-outage
webhook example is `evaluation/order-service-unavailable.json`. Initial
live-test observations are recorded in `evaluation/results.md`.

The GitHub Actions workflow runs those tests and builds the container image.
