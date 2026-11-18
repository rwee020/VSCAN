import os

import psycopg
from dotenv import load_dotenv


load_dotenv()


def connect_db():
    return psycopg.connect(
        dbname=os.getenv("DB_NAME"),
        user=os.getenv("DB_USER"),
        password=os.getenv("DB_PASSWORD"),
        host=os.getenv("DB_HOST"),
        port=os.getenv("DB_PORT"),
        connect_timeout=5
    )

def get_scan_results(upload_id,page,page_size=5):
    offset = (page - 1) * page_size

    with connect_db() as conn:
        with conn.cursor() as cur:

            cur.execute(
                """
                SELECT
                    software_name,
                    software_version,
                    cve_id,
                    vulnerability_name
                FROM scan_results
                WHERE upload_id = %s
                ORDER BY id
                LIMIT %s OFFSET %s;
                """,
                (
                    upload_id,
                    page_size,
                    offset
                )
            )

            results = cur.fetchall()

            cur.execute(
                """
                SELECT COUNT(*)
                FROM scan_results
                WHERE upload_id = %s;
                """,
                (upload_id,)
            )

            total = cur.fetchone()[0]

    return results, total

def save_scan_results(upload_id, matches):

    if not matches:
        return

    with connect_db() as conn:
        with conn.cursor() as cur:

            rows = []

            for item in matches:
                rows.append(
                    (
                        upload_id,
                        item.get("software_name"),
                        item.get("software_version"),
                        item.get("publisher"),
                        item.get("cve_id"),
                        item.get("vendor"),
                        item.get("product"),
                        item.get("vulnerability_name"),
                        item.get("date_added")
                    )
                )

            cur.executemany(
                """
                INSERT INTO scan_results (
                    upload_id,
                    software_name,
                    software_version,
                    publisher,
                    cve_id,
                    vendor_project,
                    product,
                    vulnerability_name,
                    date_added
                )
                VALUES (
                    %s, %s, %s, %s, %s,
                    %s, %s, %s, %s
                );
                """,
                rows
            )

def save_uploaded_file(line_user_id,file_name,message_id,file_size,software_data):
    with connect_db() as conn:
        with conn.cursor() as cur:

            # 1. 建立或取得使用者
            cur.execute(
                """
                INSERT INTO users (line_user_id)
                VALUES (%s)
                ON CONFLICT (line_user_id)
                DO UPDATE SET
                    line_user_id = EXCLUDED.line_user_id
                RETURNING id;
                """,
                (line_user_id,)
            )

            user_id = cur.fetchone()[0]


            # 2. 建立這次上傳紀錄
            cur.execute(
                """
                INSERT INTO upload_file (
                    user_id,
                    file_name,
                    message_id,
                    file_size
                )
                VALUES (%s, %s, %s, %s)
                RETURNING id;
                """,
                (
                    user_id,
                    file_name,
                    message_id,
                    file_size
                )
            )

            upload_id = cur.fetchone()[0]


            # 3. 整理軟體資料
            software_rows = []

            for item in software_data:
                software_rows.append(
                    (
                        upload_id,
                        item.get("DisplayName"),
                        item.get("DisplayVersion"),
                        item.get("Publisher")
                    )
                )


            # 4. 寫入 software_items
            cur.executemany(
                """
                INSERT INTO software_items (
                    upload_id,
                    display_name,
                    display_version,
                    publisher
                )
                VALUES (%s, %s, %s, %s);
                """,
                software_rows
            )


    return upload_id