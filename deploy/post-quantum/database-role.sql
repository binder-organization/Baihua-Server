\getenv application_role BAIHUA_DB_ROLE
\getenv application_password BAIHUA_DB_PASSWORD
\getenv application_database POSTGRES_DB

BEGIN;
SELECT format(
    'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD %L',
    :'application_role', :'application_password'
) \gexec
SELECT format('ALTER DATABASE %I OWNER TO %I', :'application_database', :'application_role') \gexec
COMMIT;
