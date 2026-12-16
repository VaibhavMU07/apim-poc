CREATE TABLE IF NOT EXISTS adb_employee_poc.employee_security.peoplecore_users (
  user_id STRING NOT NULL,
  email_lookup STRING NOT NULL,
  password_hash STRING NOT NULL,
  encrypted_profile STRING NOT NULL,
  profile_nonce STRING NOT NULL,
  wrapped_dek STRING NOT NULL,
  dek_nonce STRING,
  key_id STRING NOT NULL,
  encryption_algorithm STRING NOT NULL,
  created_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP
) USING DELTA;
