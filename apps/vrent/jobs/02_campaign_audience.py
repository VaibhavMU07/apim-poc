# Databricks notebook source
# Builds a token-only audience; contact resolution and notification happen in the authorized backend.
dbutils.widgets.text("campaign_id","")
dbutils.widgets.text("source_table","vrent_catalog.analytics.tokenized_sales")
dbutils.widgets.text("output_path","")
dbutils.widgets.text("minimum_spend","0")
cid=dbutils.widgets.get("campaign_id")
if not cid: raise ValueError("campaign_id is required")
df=spark.table(dbutils.widgets.get("source_table"))
required={"token","vendor_id","bill_total","consent"}
missing=required-set(df.columns)
if missing: raise ValueError(f"Source table missing columns: {sorted(missing)}")
audience=df.filter("consent = true").filter(df.bill_total >= float(dbutils.widgets.get("minimum_spend")))
if dbutils.widgets.get("output_path"):
    audience.select("token","vendor_id","bill_total").write.mode("overwrite").format("delta").save(dbutils.widgets.get("output_path"))
print(f"Campaign {cid}: eligible token count={audience.count()}")
