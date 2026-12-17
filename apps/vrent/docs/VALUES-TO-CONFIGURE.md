# Values and resource keys to configure before deployment

## Existing Databricks App resources — keep

- `azure-tenant-id`
- `azure-client-id`
- `azure-client-secret`
- `cosmos-uri`
- `cosmos-key`

## New Databricks App secret resources to add

| Resource key | Value to store | Used for |
|---|---|---|
| `flask-secret` | Long random session signing secret | Flask session cookies |
| `fingerprint-hmac-key` | Separate long random HMAC key | Stable vendor-scoped fingerprinting |
| `apim-backend-secret` | Long random shared secret | APIM-to-Flask trust check |
| `redis-password` | Redis access key/password | Redis TLS authentication |
| `eventhub-connection-string` | Send-only SAS connection string | Event Hubs publishing |
| `employee-client-secret` | Employee Entra app client secret | Employee OIDC |
| `vendor-client-secret` | Vendor Entra/External ID app client secret | Vendor OIDC |

## Databricks app.yaml values to replace

- `REPLACE_WITH_EMPLOYEE_APP_CLIENT_ID`
- `REPLACE_WITH_EMPLOYEE_TENANT_ID`
- `REPLACE_WITH_VENDOR_APP_CLIENT_ID`
- `REPLACE_WITH_VENDOR_EXTERNAL_ID_AUTHORITY`
- `REPLACE_WITH_INGEST_JOB_ID`
- `REPLACE_WITH_CAMPAIGN_JOB_ID`
- `REPLACE_WITH_EXPORT_JOB_ID`

## APIM Named Values to create

| Named Value | Secret? | Purpose |
|---|---:|---|
| `vrent-backend-secret` | Yes | Same value as Databricks App `apim-backend-secret` |
| `databricks-apim-client-id` | No | Databricks service principal OAuth client ID |
| `databricks-apim-client-secret` | Yes | Databricks service principal OAuth secret |

The Databricks principal used by APIM must be provisioned in the Databricks workspace and granted `CAN USE` on the Vrent App. This is separate from the employee/vendor app registrations. You may use a suitable existing service principal if it is already provisioned and least-privilege access is granted.

## Entra vendor API values

- Vendor API audience/application ID
- Vendor tenant/External ID issuer and OpenID configuration URL
- `Vrent.VendorApi` app role (or update the policy to match the role you create)
- Stable `extension_vendorId` claim, or a reviewed APIM mapping from authenticated client ID to vendor ID

Do not commit actual values or secrets to GitHub.
