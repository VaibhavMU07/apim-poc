# Databricks notebook source
# Tokenized-only export preparation. No direct detokenization or HSM key access in Spark.
dbutils.widgets.text("source_table","vrent_catalog.analytics.tokenized_sales")
dbutils.widgets.text("output_path","")
dbutils.widgets.text("vendor_id","")
df=spark.table(dbutils.widgets.get("source_table"))
required={"token","vendor_id","bill_total"}
missing=required-set(df.columns)
if missing: raise ValueError(f"Source table missing columns: {sorted(missing)}")
vendor_id=dbutils.widgets.get("vendor_id")
if vendor_id: df=df.filter(df.vendor_id==vendor_id)
if dbutils.widgets.get("output_path"):
    df.select("token","vendor_id","bill_total").write.mode("overwrite").format("delta").save(dbutils.widgets.get("output_path"))
print(f"Tokenized export prepared; rows={df.count()}")
