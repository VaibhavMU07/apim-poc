# Vrent APIM backend API contract

These routes are backend integration endpoints for Azure API Management. They are intentionally not displayed in the vendor-facing web UI.

- `POST /api/v1/tokenize`
- `POST /api/v1/detokenize`
- `POST /api/v1/sale`
- `POST /api/v1/ingestion`

APIM must validate OAuth2/JWT, enforce product/subscription and rate-limit policies, remove caller-supplied identity headers, and inject a trusted vendor identity plus backend authentication secret. The application must reject requests without the trusted backend authentication in Azure mode.

Do not expose these endpoints as a public API catalogue in the browser UI. Vendor-facing documentation, if required later, should be a separate authenticated developer portal managed through APIM.
