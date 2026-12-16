# Databricks notebook source
# Parameters: vendor_id, input_path, target_table
# Security: do not print raw input rows or customer PII in notebook output/logs.
dbutils.widgets.text("vendor_id", "")
dbutils.widgets.text("input_path", "")
dbutils.widgets.text("target_table", "vrent_catalog.tokenized.customer_events")
vendor_id=dbutils.widgets.get("vendor_id")
input_path=dbutils.widgets.get("input_path")
target_table=dbutils.widgets.get("target_table")
if not vendor_id or not input_path:
    raise ValueError("vendor_id and input_path are required")
source=spark.read.option("header",True).csv(input_path)
required={"mobile"}
missing=required-set(source.columns)
if missing: raise ValueError(f"Missing required columns: {sorted(missing)}")
# In production, call the private Vrent tokenization service using workload identity.
# Do not implement HSM key unwrap in Spark; DEKs/plaintext must remain in backend service.
metadata=source.selectExpr("current_timestamp() as ingested_at").limit(0)
print(f"Validated ingestion request for vendor={vendor_id}; rows={source.count()}")
