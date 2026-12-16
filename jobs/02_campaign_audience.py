# Databricks notebook source
# Parameters: campaign_id, source_table, output_path
dbutils.widgets.text("campaign_id","")
dbutils.widgets.text("source_table","vrent_catalog.analytics.tokenized_sales")
dbutils.widgets.text("output_path","")
cid=dbutils.widgets.get("campaign_id")
source=spark.table(dbutils.widgets.get("source_table"))
# Source table must contain token, bill_total, consent, vendor_id. Never PII.
eligible=source.filter("consent = true")
eligible.createOrReplaceTempView("eligible_tokens")
# Campaign-specific spend filters are supplied as parameters in production.
if dbutils.widgets.get("output_path"):
    eligible.select("token","vendor_id","bill_total").write.mode("overwrite").parquet(dbutils.widgets.get("output_path"))
print(f"Campaign audience prepared for campaign_id={cid}; consent filter applied.")
