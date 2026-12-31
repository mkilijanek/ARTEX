# LLM provider deployment security

ARTEX does not ship, install or operate LiteLLM, vLLM, or any other LLM gateway.
It speaks to **operator-owned OpenAI-compatible HTTP endpoints** only. The
built-in profile formats (`anthropic`, `openai`, `openai-responses`, `ollama`)
are wire-format labels; they do not imply that the endpoint is run by Anthropic,
OpenAI, Ollama, or any other named product. An operator may place a LiteLLM
proxy, a vLLM inference server, or any other compatible gateway in front of the
endpoint ARTEX calls, and ARTEX has no visibility into that choice from the
responses it receives.

This document records the security posture for deployments that use LiteLLM or
vLLM as the upstream for an OpenAI-compatible endpoint consumed by ARTEX.

## Product presence in ARTEX

| Product | Bundled in ARTEX? | Evidence | Status |
|---|---|---|---|
| LiteLLM | **No** | Not in `go.mod`, `web/package.json`, any `Dockerfile*`, `docker-compose*.yml`, `example-deployment/`, `scripts/detect/requirements.txt`, or the provider code (built image SBOMs were not inspected) (`agent/provider.go`, `server/llmpool.go`, `web/src/app/(main)/system/llm/page.tsx`). No Python `requirements*.txt` or `pyproject.toml` references it. | **Absent** – ARTEX is only a client of an operator endpoint. |
| vLLM | **No** | Same files inspected (built image SBOMs were not inspected); no vLLM package, image, service, or Helm chart is shipped. | **Absent** – ARTEX is only a client of an operator endpoint. |

Because neither product is bundled, ARTEX cannot patch them. The operator is
responsible for the version, configuration, and hardening of any LiteLLM or
vLLM deployment that ARTEX connects to.

## Tracked advisories

The following CVEs affect LiteLLM and vLLM. Use a **maintained fixed release at
or above the most conservative published fixed threshold** from the authoritative
vendor advisory. Do not rely on a vulnerable release, and do not assume that
"OpenAI-compatible" means the gateway is unaffected.

| CVE | Product | Advisory reference | Fixed version | Applicability to ARTEX |
|---|---|---|---|---|
| CVE-2026-40217 | LiteLLM | no link in the tracking issue (#985); see the vendor advisory and the GHSA below | UNKNOWN here; read it from the advisory | not bundled; operator-owned, UNKNOWN per deployment |
| CVE-2026-42208 | LiteLLM | <https://nvd.nist.gov/vuln/detail/CVE-2026-42208> | UNKNOWN here; read it from the advisory | not bundled; operator-owned, UNKNOWN per deployment |
| CVE-2026-49468 | LiteLLM | <https://nvd.nist.gov/vuln/detail/CVE-2026-49468> | UNKNOWN here; read it from the advisory | not bundled; operator-owned, UNKNOWN per deployment |
| CVE-2026-59822 | LiteLLM | <https://nvd.nist.gov/vuln/detail/CVE-2026-59822> | UNKNOWN here; read it from the advisory | not bundled; operator-owned, UNKNOWN per deployment |
| CVE-2026-48746 | vLLM | <https://nvd.nist.gov/vuln/detail/CVE-2026-48746> | UNKNOWN here; read it from the advisory | not bundled; operator-owned, UNKNOWN per deployment |

The LiteLLM GitHub advisory <https://github.com/advisories/GHSA-wxxx-gvqv-xp7p> carries conflicting fixed-version
metadata versus its narrative. Use a maintained fixed release, and at least the more conservative of the published
thresholds. This page names no fixed version on purpose: the fixed releases are the vendor's statement, and they were
not verified when this page was written.

ARTEX does not probe, scan, or query the upstream gateway to discover its
product name or version. Any version not recorded in the operator's own
inventory is **UNKNOWN** and must be treated as potentially affected until the
operator verifies it against the advisories above.

## Secure external deployment prerequisites

If you run LiteLLM, vLLM, or another OpenAI-compatible gateway for ARTEX, apply
these controls before pointing ARTEX at it:

1. **Private authenticated endpoint.** The gateway must not be reachable from
   untrusted networks. Require a strong API key or token for every request.
   ARTEX stores the key in the profile (`api_key`) and sends it to the
   endpoint as the credential; never expose it in logs, reports, URLs, or version
   inventories.
2. **TLS in transit.** Use `https://` for the base or fixed endpoint URL. Do not
   disable certificate verification; ARTEX does not provide an "insecure" TLS
   mode for LLM profiles.
3. **Restricted admin access.** LiteLLM's admin UI, vLLM's admin endpoints, and
   any model-management API must be reachable only from an administrative
   network path, never from the same interface that serves the OpenAI-compatible
   completion endpoint.
4. **Least privilege.** Run the gateway service with the minimum permissions
   needed. It must not have access to secrets, databases, or infrastructure APIs
   beyond what is strictly required to serve completions.
5. **No untrusted custom-code guardrails.** Do not load guardrails, callbacks,
   plugins, or pre/post-processing rules from untrusted sources. Custom code in
   the request path can turn a prompt-injection or model-output flaw into remote
   code execution or credential theft.
6. **Inventory and patch cadence.** Maintain a written inventory of every
   LiteLLM/vLLM instance, its exact version, and the advisory status. Re-verify
   promptly after a new advisory or fixed release. Unverifiable versions are
   **UNKNOWN** and must be assumed affected.

## What ARTEX does not do

- ARTEX does not bundle LiteLLM or vLLM, so it cannot fix them for you.
- ARTEX does not automatically probe the gateway version or run attack tests.
- ARTEX does not treat "OpenAI-compatible" as a product identity; the operator
  must know what software is behind the endpoint.

## Reporting and tracking

This assessment is linked to tracker #981. Coordinate any future provider
integration work with that tracker so that bundled or referenced dependencies are
re-evaluated against this page.
