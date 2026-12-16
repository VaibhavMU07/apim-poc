# Vrent Platform v3 — VM-first lab package

This package is a consolidated development foundation for the Vrent workflow:
- Vendor portal with local demo sign-in, individual and CSV tokenization
- APIM-facing vendor APIs for tokenize, detokenize, sales and ingestion
- AES-256-GCM encryption with per-record DEKs and local development KEK wrapping
- Optional Azure Managed HSM wrap/unwrap adapter
- Local SQLite lab store plus optional Cosmos DB vault document persistence
- Internal employee console for vault, sales, consent, campaigns and audit
- Optional Databricks Jobs, Event Hubs, Redis and email/WhatsApp provider adapters
- Databricks notebook starter files

## Important truth about this package
This is a runnable lab foundation, not a production-certified complete platform. Local SQLite is the lab system of record. Cosmos persistence is an integration adapter and must be made authoritative before production. Managed HSM is used only when HSM_KEY_ID and managed identity permissions are configured. Databricks notebooks are starter workflows and require workspace table/schema/job configuration. Employee Entra OIDC and vendor Entra External ID/OIDC portal sign-in, plus APIM policies, must be configured before Azure deployment. Real email/WhatsApp delivery must be separately configured and tested with consent and compliance controls. Redis is optional and not yet required by app routes.

## Run on Ubuntu VM
```bash
sudo apt update
sudo apt install -y python3-venv python3-pip unzip git
mkdir -p ~/vrent-platform
cd ~/vrent-platform
unzip -o vrent-platform-v3.zip
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python -c "from server import app; print(app.url_map)"
gunicorn --workers 2 --bind 127.0.0.1:8002 server:app
```
Open through SSH tunnel or configure a reverse proxy. Do not expose the development server directly to the internet.

## Test locally
```bash
curl http://127.0.0.1:8002/health
curl -X POST http://127.0.0.1:8002/api/v1/tokenize \
 -H 'Content-Type: application/json' \
 -H 'X-Vrent-Vendor: demo-vendor' \
 -d '{"mobile":"9000000001","consent":true}'
```
Local `VR_MODE=dev` uses demo vendor identity. Do not use real customer information.

## Git
```bash
git init
git add .
git commit -m "Build Vrent platform lab v3"
git branch -M main
git remote add origin https://github.com/ORG/vrent-platform.git
git push -u origin main
```
Do not commit `.env`, tokens, certificates, HSM security-domain files or credentials.

## Databricks Apps
Upload this project root to the new Databricks workspace or connect the Git repository. Configure App resources/secrets and `app.yaml`. Use a supported private connectivity design for Cosmos/HSM/Event Hubs. App source must contain `server.py`, `vrent_app/`, `templates/`, `static/`, `jobs/`, `requirements.txt`, `app.yaml`.

## Main routes
- `/` dashboard
- `/vendor` vendor portal
- `/vault` employee vault
- `/sales` employee sales ledger
- `/campaigns` employee campaign console
- `/audit` employee audit
- `/employee` employee sign-in information
- `/api/v1/tokenize`, `/api/v1/detokenize`, `/api/v1/sale`, `/api/v1/ingestion`

See `docs/` before configuring APIM and Azure integrations.
