# Databricks notebook source
# Vrent bulk ingestion job. Input must already be tokenized; raw PII must never enter Spark.
dbutils.widgets.text("vendor_id", "")
dbutils.widgets.text("input_path", "")
dbutils.widgets.text("target_table", "vrent_catalog.analytics.tokenized_ingestion")
vendor_id=dbutils.widgets.get("vendor_id")
input_path=dbutils.widgets.get("input_path")
target_table=dbutils.widgets.get("target_table")
if not vendor_id or not input_path: raise ValueError("vendor_id and input_path are required")
if not (input_path.startswith("abfss://") or input_path.startswith("/Volumes/")):
    raise ValueError("input_path must be an approved ADLS Gen2 or Unity Catalog Volume URI")
df=spark.read.format("parquet").load(input_path)
required={"token","vendor_id","event_type","event_time"}
missing=required-set(df.columns)
if missing: raise ValueError(f"Tokenized input missing columns: {sorted(missing)}")
if "mobile" in df.columns or "phone" in df.columns or "email" in df.columns:
    raise ValueError("Raw PII columns are not permitted in this notebook")
scoped=df.filter(df.vendor_id==vendor_id)
(scoped.write.format("delta").mode("append").option("mergeSchema","true").saveAsTable(target_table))
print(f"Ingestion completed for vendor scope; rows={scoped.count()}")
