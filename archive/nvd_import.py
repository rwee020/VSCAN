import json
import time
import urllib.error
import urllib.parse
import urllib.request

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


def get_scan_cve_ids(upload_id):
    # 只取指定掃描批次中不重複且有效的 CVE ID。
    conn = connect_db()

    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT DISTINCT cve_id
                FROM scan_results
                WHERE upload_id = %s
                  AND cve_id IS NOT NULL
                ORDER BY cve_id
                """,
                (upload_id,)
            )

            rows = cur.fetchall()

        return [row[0] for row in rows]

    finally:
        conn.close()


def parse_basic_info(data):
    # 將 NVD 回應整理成資料庫欄位，並擷取受影響產品與版本範圍。
    vulnerabilities = data.get("vulnerabilities", [])

    if not vulnerabilities:
        return None

    cve = vulnerabilities[0]["cve"]

    cve_id = cve.get("id")
    published = cve.get("published")
    last_modified = cve.get("lastModified")
    status = cve.get("vulnStatus")

    # description
    description = None
    for item in cve.get("descriptions", []):
        if item.get("lang") == "en":
            description = item.get("value")
            break
    # CVSS
    cvss_score = None
    severity = None

    metrics = cve.get("metrics", {})

    if "cvssMetricV31" in metrics:
        cvss_data = metrics["cvssMetricV31"][0]["cvssData"]

        cvss_score = cvss_data.get("baseScore")
        severity = cvss_data.get("baseSeverity")
    
    
    affected_products = []
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if not match.get("vulnerable", False):
                    continue

                cpe_info = parse_cpe(match.get("criteria"))

                affected_products.append({
                    "cpe": match.get("criteria"),
                    "cpe_info": cpe_info,
                    "version_start_including": match.get("versionStartIncluding"),
                    "version_start_excluding": match.get("versionStartExcluding"),
                    "version_end_including": match.get("versionEndIncluding"),
                    "version_end_excluding": match.get("versionEndExcluding")
                })

    return {
        "cve_id": cve_id,
        "description": description,
        "published": published,
        "last_modified": last_modified,
        "status": status,
        "cvss_score": cvss_score,
        "severity": severity,
        "affected_products": affected_products
    }

def get_nvd_cve(cve_id):
    # 透過 NVD CVE API 依 CVE ID 查詢單筆漏洞資料。
    base_url = (
        "https://services.nvd.nist.gov/rest/json/cves/2.0"
    )

    params = urllib.parse.urlencode(
        {
            "cveId": cve_id
        }
    )

    url = f"{base_url}?{params}"

    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "VSCAN/1.0"
        }
    )

    with urllib.request.urlopen(
        request,
        timeout=15
    ) as response:

        data = json.loads(
            response.read().decode("utf-8")
        )

    return data

def parse_cpe(cpe):
    # 依 CPE 2.3 欄位順序拆出產品識別資訊。
    parts = cpe.split(":")

    if len(parts) < 13:
        return None

    return {
        "part": parts[2],
        "vendor": parts[3],
        "product": parts[4],
        "version": parts[5],
        "update": parts[6],
        "edition": parts[7],
        "language": parts[8],
        "sw_edition": parts[9],
        "target_sw": parts[10],
        "target_hw": parts[11],
        "other": parts[12]
    }

def save_vulnerability(cur, info):
    # 已存在相同 CVE 時更新資料，避免重複新增。
    cur.execute(
        """
        INSERT INTO vulnerabilities (
            cve_id,
            description,
            published,
            last_modified,
            status,
            cvss_score,
            severity
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s)

        ON CONFLICT (cve_id)
        DO UPDATE SET
            description = EXCLUDED.description,
            published = EXCLUDED.published,
            last_modified = EXCLUDED.last_modified,
            status = EXCLUDED.status,
            cvss_score = EXCLUDED.cvss_score,
            severity = EXCLUDED.severity
        """,
        (
            info.get("cve_id"),
            info.get("description"),
            info.get("published"),
            info.get("last_modified"),
            info.get("status"),
            info.get("cvss_score"),
            info.get("severity")
        )
    )

def save_affected_products(cur, info):
    # 先清除舊的產品關聯，再寫入本次 NVD 回傳的完整清單。
    cve_id = info.get("cve_id")

    cur.execute(
        """
        DELETE FROM affected_products
        WHERE cve_id = %s
        """,
        (cve_id,)
    )

    for item in info.get("affected_products", []):
        cpe_info = item.get("cpe_info") or {}

        cur.execute(
            """
            INSERT INTO affected_products (
                cve_id,
                cpe,
                part,
                vendor,
                product,
                version,
                update_version,
                edition,
                language,
                sw_edition,
                target_sw,
                target_hw,
                other,
                version_start_including,
                version_start_excluding,
                version_end_including,
                version_end_excluding
            )
            VALUES (
                %s, %s, %s, %s, %s,
                %s, %s, %s, %s, %s,
                %s, %s, %s, %s, %s,
                %s, %s
            )
            """,
            (
                cve_id,
                item.get("cpe"),
                cpe_info.get("part"),
                cpe_info.get("vendor"),
                cpe_info.get("product"),
                cpe_info.get("version"),
                cpe_info.get("update"),
                cpe_info.get("edition"),
                cpe_info.get("language"),
                cpe_info.get("sw_edition"),
                cpe_info.get("target_sw"),
                cpe_info.get("target_hw"),
                cpe_info.get("other"),
                item.get("version_start_including"),
                item.get("version_start_excluding"),
                item.get("version_end_including"),
                item.get("version_end_excluding")
            )
        )


def get_cisa_cve_ids(limit=5):
    conn = connect_db()

    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT cve_id
                FROM cisa_kev
                ORDER BY date_added DESC
                LIMIT %s
                """,
                (limit,)
            )

            rows = cur.fetchall()

        return [row[0] for row in rows]

    finally:
        conn.close()



print("=== NVD CVE 查詢測試 ===")

# 以指定 upload_id 的掃描結果作為本次同步清單。
cve_ids = get_scan_cve_ids(
    upload_id=8
)

print(
    f"這次需要同步 {len(cve_ids)} 個 CVE"
)

conn = connect_db()

try:
    with conn.cursor() as cur:

        for cve_id in cve_ids:
            print(f"正在處理：{cve_id}")

            # NVD 限流時等待後重試，其他 HTTP 錯誤則直接中止。
            for attempt in range(3):
                try:
                    data = get_nvd_cve(cve_id)
                    break

                except urllib.error.HTTPError as e:
                    if e.code == 429:
                        print(
                            f"{cve_id} 遇到 429，等待 10 秒後重試..."
                        )
                        time.sleep(10)
                    else:
                        raise
            else:
                print(
                    f"{cve_id} 多次重試仍失敗，跳過"
                )
                continue
            info = parse_basic_info(data)

            if not info:
                print(f"{cve_id} 找不到 NVD 資料")
                continue

            save_vulnerability(cur, info)
            save_affected_products(cur, info)

            print(f"{cve_id} 已寫入")
            time.sleep(6)

    # 所有 CVE 都處理完成後一次提交，確保本批次結果一致。
    conn.commit()

    print("資料已成功寫入資料庫。")

except Exception as e:
    # 發生錯誤時撤銷尚未提交的變更。
    conn.rollback()
    print("資料庫寫入失敗：", e)

finally:
    conn.close()