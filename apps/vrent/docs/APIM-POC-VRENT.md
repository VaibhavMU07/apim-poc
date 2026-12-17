# Vrent API Management POC

## Purpose
Use Azure API Management as the controlled vendor API gateway in front of the Vrent Databricks App backend.

## Vendor API surface
- `POST /api/v1/tokenize` — create/reuse a token for an authorized vendor.
- `POST /api/v1/detokenize` — return authorized customer data only after ownership, purpose and consent checks.
- `POST /api/v1/sale` — record a token-linked sale.
- `POST /api/v1/ingestion` — request a bulk ingestion job using a storage file reference.

## Required APIM policies
1. Validate OAuth2 access token/JWT issuer, audience, signature and expiry.
2. Apply per-vendor rate limits and quotas using a stable vendor claim.
3. Remove caller-supplied `X-Vrent-Vendor` and `X-Vrent-Backend-Secret` headers.
4. Set `X-Vrent-Vendor` from the validated JWT claim (for example `azp` or a mapped vendor claim).
5. Set `X-Vrent-Backend-Secret` from an APIM named value backed by Key Vault; never expose it to callers.
6. Forward only to the Vrent backend and restrict backend ingress to APIM/network-approved sources.
7. Emit metadata-only diagnostics; never log PII, access tokens, wrapped/plain DEKs or secrets.

## POC test cases
- Valid vendor token can call tokenize and sale.
- Missing/invalid/expired token is rejected by APIM.
- Vendor A cannot detokenize Vendor B's token.
- Missing consent or purpose blocks detokenization.
- Rate limit is enforced independently per vendor.
- Caller-supplied identity headers are overwritten and cannot impersonate another vendor.
- Employee-only pages (`/employee/dashboard`, `/vault`, `/sales`, `/campaigns`, `/audit`) are not exposed as vendor operations and require employee session authentication.

## Important deployment note
The Flask app must be reachable from APIM through a private or otherwise restricted backend path. Do not expose the development Gunicorn port publicly without source restrictions. Configure APIM's backend secret and vendor claim mapping as deployment settings, not source-code literals.
