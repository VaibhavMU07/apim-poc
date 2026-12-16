import os
from dotenv import load_dotenv
from databricks import sql
from databricks.sdk.core import Config, oauth_service_principal

load_dotenv()

# Remove Azure authentication variables for this Databricks test.
# They are not needed for Databricks OAuth M2M.
for key in (
    "ARM_CLIENT_ID",
    "ARM_CLIENT_SECRET",
    "ARM_TENANT_ID",
):
    os.environ.pop(key, None)

hostname = os.environ["DATABRICKS_SERVER_HOSTNAME"]
http_path = os.environ["DATABRICKS_HTTP_PATH"]

config = Config(
    host=f"https://{hostname}",
    client_id=os.environ["DATABRICKS_CLIENT_ID"],
    client_secret=os.environ["DATABRICKS_CLIENT_SECRET"],
)

print("Connecting to Databricks using OAuth M2M...")

try:
    with sql.connect(
        server_hostname=hostname,
        http_path=http_path,
        credentials_provider=lambda: oauth_service_principal(config),
    ) as connection:

        with connection.cursor() as cursor:
            cursor.execute("SELECT current_user()")
            print("Authenticated principal:", cursor.fetchone()[0])

            table = os.environ["DATABRICKS_TABLE"]
            cursor.execute(f"SELECT COUNT(*) FROM {table}")
            print("PeopleCore table row count:", cursor.fetchone()[0])

    print("SUCCESS: Databricks connection verified.")

except Exception as error:
    print("CONNECTION FAILED:", type(error).__name__)
    print("Details:", str(error))

