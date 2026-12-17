# APIM policy requirements

1. Import `apim/openapi-vrent.json` into APIM `trent-apim-v` with API suffix `vrent`.
2. Validate vendor JWT signature, issuer, audience, expiry and app role (`Vrent.VendorApi`).
3. Map validated claims/client identity to a stable vendor ID. Never accept vendor ID from caller body or caller-controlled header.
4. Remove/overwrite caller-supplied `X-Vrent-Vendor`, `X-Vrent-Backend-Secret` and `Authorization` before adding trusted backend headers.
5. Inject `X-Vrent-Backend-Secret` from APIM Named Value `vrent-backend-secret`.
6. Obtain a Databricks OAuth M2M token from the workspace OIDC token endpoint using a Databricks service principal with `CAN USE` permission on Vrent App. Use APIM Named Values `databricks-apim-client-id` and `databricks-apim-client-secret`.
7. Set backend to `https://vrent-7405605138253641.1.azure.databricksapps.com`; forward API path unchanged.
8. Apply per-vendor rate limits and quotas, operation-specific limits, request size/content validation and optional partner IP filtering.
9. Do not cache tokenization/detokenization/token metadata responses. Never cache PII or cross-vendor responses.
10. Configure CORS only for exact trusted browser origins; CORS is not authentication.
11. Use mTLS only for partners with managed client certificates and a reviewed vendor-to-certificate mapping.
12. Enable diagnostics with request ID, operation, status and duration only. Never log PII, request bodies, authorization headers, secrets, wrapped DEKs or plaintext values.

See `apim/policies/vendor-api-policy.xml` for the baseline template and `docs/APIM-POC-SCENARIOS.md` for additional experiments. Replace all placeholders and test the Databricks M2M token call separately before applying the full policy.
