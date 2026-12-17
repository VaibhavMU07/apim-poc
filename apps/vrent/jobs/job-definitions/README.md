# Databricks Jobs setup

Create four Jobs in workspace `adb-employee-poc`, using the existing notebooks in this repository after syncing them into a workspace folder or Git folder:

| Job | Notebook | Parameters |
|---|---|---|
| Vrent Bulk Ingestion | `jobs/01_bulk_ingestion.py` | `vendor_id`, `input_path`, `target_table` |
| Vrent Campaign Audience | `jobs/02_campaign_audience.py` | `campaign_id`, `source_table`, `output_path`, `minimum_spend` |
| Vrent Tokenized Export | `jobs/03_export_prepare.py` | `source_table`, `output_path`, `vendor_id` |
| Vrent Daily Metrics | `jobs/04_daily_metrics.py` | `source_table`, `target_table` |

Copy each created Job ID into the matching `DATABRICKS_*_JOB_ID` environment variable in `app.yaml`, then add the app service principal `CAN MANAGE RUN` permission on each job (or the least-privilege run permission supported by the workspace). Give the job's run-as identity only the required Unity Catalog and storage permissions.

The ingestion notebook intentionally accepts only tokenized Parquet files. The current Flask CSV upload is a demo convenience and must not submit raw phone/mobile CSVs directly to Spark. A production bulk flow needs an authorized backend preprocessing stage that tokenizes each row, writes tokenized-only staging data to ADLS/Unity Catalog Volume, and then submits the job.
