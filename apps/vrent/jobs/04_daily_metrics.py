# Databricks notebook source
# Aggregate metrics only; never select plaintext PII or encryption material.
dbutils.widgets.text("source_table","vrent_catalog.analytics.tokenized_sales")
dbutils.widgets.text("target_table","vrent_catalog.analytics.vrent_daily_metrics")
df=spark.table(dbutils.widgets.get("source_table"))
required={"token","vendor_id","bill_total","sale_timestamp"}
missing=required-set(df.columns)
if missing: raise ValueError(f"Source table missing columns: {sorted(missing)}")
from pyspark.sql.functions import to_date, sum as _sum, countDistinct, count
metrics=(df.groupBy(to_date("sale_timestamp").alias("sale_date"),"vendor_id")
         .agg(count("token").alias("sale_count"),countDistinct("token").alias("unique_tokens"),_sum("bill_total").alias("gross_sales")))
metrics.write.format("delta").mode("append").saveAsTable(dbutils.widgets.get("target_table"))
print(f"Daily aggregate rows written={metrics.count()}")
