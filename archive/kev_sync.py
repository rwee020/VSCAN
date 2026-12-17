import requests
import os
import psycopg

from dotenv import load_dotenv


load_dotenv()


JSON_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


# ==========================
# 連接資料庫
# ==========================

def connect_db():
    return psycopg.connect(
        dbname=os.getenv("DB_NAME"),
        user=os.getenv("DB_USER"),
        password=os.getenv("DB_PASSWORD"),
        host=os.getenv("DB_HOST"),
        port=os.getenv("DB_PORT"),
        connect_timeout=5
    )


# ==========================
# 下載 CISA KEV JSON
# ==========================

response = requests.get(
    JSON_URL,
    timeout=30
)

response.raise_for_status()

data = response.json()

vulnerabilities = data["vulnerabilities"]


# ==========================
# 整理成資料庫要的格式
# ==========================

rows = []

for vuln in vulnerabilities:

    rows.append(
        (
            vuln.get("cveID"),
            vuln.get("vendorProject"),
            vuln.get("product"),
            vuln.get("vulnerabilityName"),
            vuln.get("dateAdded"),
            vuln.get("shortDescription"),
            vuln.get("requiredAction"),
            vuln.get("dueDate"),
            vuln.get("knownRansomwareCampaignUse"),
            vuln.get("notes")
        )
    )


print(
    f"準備同步 {len(rows)} 筆 CISA KEV 資料..."
)


# ==========================
# 寫入 PostgreSQL
# ==========================

conn = connect_db()

try:

    with conn.cursor() as cur:

        cur.executemany(
            """
            INSERT INTO cisa_kev (
                cve_id,
                vendor_project,
                product,
                vulnerability_name,
                date_added,
                short_description,
                required_action,
                due_date,
                known_ransomware_campaign_use,
                notes
            )
            VALUES (
                %s, %s, %s, %s, %s,
                %s, %s, %s, %s, %s
            )

            ON CONFLICT (cve_id)
            DO UPDATE SET
                vendor_project = EXCLUDED.vendor_project,
                product = EXCLUDED.product,
                vulnerability_name = EXCLUDED.vulnerability_name,
                date_added = EXCLUDED.date_added,
                short_description = EXCLUDED.short_description,
                required_action = EXCLUDED.required_action,
                due_date = EXCLUDED.due_date,
                known_ransomware_campaign_use =
                    EXCLUDED.known_ransomware_campaign_use,
                notes = EXCLUDED.notes
            """,
            rows
        )

    conn.commit()

    print(
        f"CISA KEV 同步完成，共處理 {len(rows)} 筆資料"
    )


except Exception as e:

    conn.rollback()

    print(
        "同步失敗：",
        e
    )


finally:

    conn.close()