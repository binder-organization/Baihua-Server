import os

import psycopg2


def database_connection():
    return psycopg2.connect(
        connect_timeout=5,
        host=os.environ["POSTGRES_HOST"],
        port=os.environ["POSTGRES_PORT"],
        user=os.environ["POSTGRES_USER"],
        password=os.environ["POSTGRES_PASSWORD"],
        dbname=os.environ["POSTGRES_DB"],
    )


def stored_reference_count(content_hash):
    connection = database_connection()
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT reference_count FROM stored_files WHERE content_hash = %s",
                (content_hash,),
            )
            row = cursor.fetchone()
            return None if row is None else row[0]
    finally:
        connection.close()


def execute_statement(statement, parameters):
    connection = database_connection()
    try:
        with connection.cursor() as cursor:
            cursor.execute(statement, parameters)
        connection.commit()
    finally:
        connection.close()
