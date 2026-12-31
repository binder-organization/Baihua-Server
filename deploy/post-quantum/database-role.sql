\getenv application_role BAIHUA_DB_ROLE
\getenv application_password BAIHUA_DB_PASSWORD
\getenv application_database POSTGRES_DB
\getenv bootstrap_role POSTGRES_USER
\getenv bootstrap_password POSTGRES_PASSWORD

SELECT (:'application_password' = :'bootstrap_password') AS bootstrap_password_matches,
       (:'application_role' = :'bootstrap_role') AS bootstrap_role_selected,
       (length(:'application_password') = 0) AS application_password_empty
\gset

\if :bootstrap_password_matches
DO $$ BEGIN RAISE EXCEPTION 'The database bootstrap password must differ from the application password.'; END $$;
\endif
\if :bootstrap_role_selected
DO $$ BEGIN RAISE EXCEPTION 'The application database role cannot be the bootstrap administrator.'; END $$;
\endif
\if :application_password_empty
DO $$ BEGIN RAISE EXCEPTION 'The application database password cannot be empty.'; END $$;
\endif

BEGIN;
SELECT format(
    'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT PASSWORD %L',
    :'application_role', :'application_password'
) \gexec
SELECT format('ALTER DATABASE %I OWNER TO %I', :'application_database', :'application_role') \gexec
SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', :'application_database') \gexec
SELECT format(
    'GRANT CONNECT, TEMPORARY ON DATABASE %I TO %I',
    :'application_database', :'application_role'
) \gexec
COMMIT;
