# Databricks notebook source
# Parameters: source_table, output_path
dbutils.widgets.text("source_table","vrent_catalog.analytics.tokenized_sales")
dbutils.widgets.text("output_path","")
df=spark.table(dbutils.widgets.get("source_table"))
# Tokenized-only export. Contact details are resolved by the authorized backend,
# not by this notebook. Signing must use a dedicated HSM signing key.
if dbutils.widgets.get("output_path"):
    df.select("token","vendor_id","bill_total").write.mode("overwrite").parquet(dbutils.widgets.get("output_path"))
print("Tokenized export prepared. Apply backend authorization and HSM signature before release.")
