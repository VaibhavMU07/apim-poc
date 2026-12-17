# Additional APIM POC scenarios for Vrent

Use these as separate APIM policy experiments after basic JWT validation and backend routing work. Do not enable every policy at once; implement and test one scenario at a time.

## POC-01 — API import and backend routing
Import `apim/openapi-vrent.json`, configure API suffix `vrent`, route to the Databricks App and verify `/api/v1/health`.

## POC-02 — OAuth/JWT validation
Validate signature, issuer, audience, expiry and the `Vrent.VendorApi` app role. Negative tests: no token, expired token, wrong audience, wrong issuer, missing role.

## POC-03 — Per-vendor rate limiting and quota
`rate-limit-by-key` and `quota-by-key` use a stable validated vendor ID, not caller IP or caller-supplied header.

## POC-04 — Header spoofing protection
Remove/overwrite `X-Vrent-Vendor`, `X-Vrent-Backend-Secret` and inbound `Authorization` before adding trusted backend values. Test attempts to impersonate another vendor.

## POC-05 — IP filtering
Apply `ip-filter` allow-list for known partner egress IP ranges only when partner IPs are stable. Avoid hardcoding developer home IPs in production.

Example policy fragment:
```xml
<ip-filter action="allow">
  <address>REPLACE_PARTNER_EGRESS_IP</address>
  <address-range from="REPLACE_RANGE_START" to="REPLACE_RANGE_END" />
</ip-filter>
```

## POC-06 — Request validation and size limits
Use `validate-content` for JSON content type/schema where supported, plus a request body size limit. Reject malformed or oversized payloads before backend execution.

```xml
<check-header name="Content-Type" failed-check-httpcode="415" failed-check-error-message="JSON required">
  <value>application/json</value>
</check-header>
```

## POC-07 — API versioning
Create `v1` and `v2` API versions using path or header versioning. Keep `v1` stable while testing a `v2` contract. Do not route based on an untrusted custom header without validation.

## POC-08 — Subscription keys and products
Create Vendor-Sandbox and Vendor-Production products. Require subscription keys for sandbox or combine subscription key with OAuth. Do not use subscription keys as a replacement for user/vendor authorization.

## POC-09 — CORS
For browser-based clients, allow only exact approved vendor portal origins. CORS is not authentication and does not protect APIs from non-browser clients.

## POC-10 — mTLS
Configure client certificates at the APIM gateway for high-trust partner integrations. Validate the client certificate and map the certificate identity to a known vendor. Do not accept arbitrary client certificate subject strings.

## POC-11 — Backend authentication
APIM obtains a Databricks OAuth M2M token using a dedicated service principal with `CAN USE` permission on the Vrent App. Never forward the vendor's Entra token directly to Databricks; Databricks Apps does not directly accept an Entra token without the required token exchange flow.

## POC-12 — Response caching
Only cache non-sensitive, vendor-independent reference data. Never cache detokenization responses, token metadata across vendor identities, or responses containing PII. For this Vrent API, leave response caching disabled by default.

## POC-13 — Retry and concurrency control
Use `retry` only for idempotent backend operations and use idempotency keys for create operations before retrying. Do not retry detokenization or token creation blindly. Use `limit-concurrency` to protect downstream services.

## POC-14 — Correlation IDs and diagnostics
Generate a gateway correlation ID, pass it to backend and return it to caller. Log status, duration, API operation and vendor ID only; never log request/response bodies, authorization headers, PII or secrets.

## POC-15 — Backend failover / circuit breaker
For a separate active/passive backend POC, configure multiple healthy backend targets and test controlled failover. Do not add a second Vrent backend until it is deployed and data consistency is addressed.

## POC-16 — Rate-limit by operation
Apply stricter limits to `/detokenize` than `/tokenize`, and independent limits to ingestion. Keep limits configurable and measure expected vendor traffic before finalizing.

## POC-17 — Mock attack/negative testing
Test missing JWT, invalid JWT, wrong audience, missing role, spoofed vendor header, missing backend secret, oversized body, invalid JSON, unapproved IP, wrong subscription key, and cross-vendor token access.

## POC-18 — Analytics and reporting
Enable APIM diagnostic logs to Log Analytics/Application Insights with sensitive header/body redaction. Build request count, latency, 4xx/5xx, throttling and backend failure dashboards.
