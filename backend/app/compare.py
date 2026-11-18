import os
import re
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

def get_affected_products(cve_id):

    conn = connect_db()

    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    cpe,
                    part,
                    vendor,
                    product,
                    version,
                    update_version,
                    version_start_including,
                    version_start_excluding,
                    version_end_including,
                    version_end_excluding
                FROM affected_products
                WHERE cve_id = %s
                """,
                (cve_id,)
            )

            rows = cur.fetchall()

    finally:
        conn.close()

    result = []

    for row in rows:
        result.append({
            "cpe": row[0],
            "part": row[1],
            "vendor": row[2],
            "product": row[3],
            "version": row[4],
            "update_version": row[5],
            "version_start_including": row[6],
            "version_start_excluding": row[7],
            "version_end_including": row[8],
            "version_end_excluding": row[9]
        })

    return result



def normalize(text):

    if not text:
        return ""

    text = text.lower()

    text = re.sub(
        r"[^a-z0-9]+",
        " ",
        text
    )

    words = text.split()

    stop_words = {
        "inc",
        "incorporated",
        "corp",
        "corporation",
        "llc",
        "ltd",
        "limited",
        "company",
        "co"
    }

    words = [
        word
        for word in words
        if word not in stop_words
    ]

    return " ".join(words)

def version_to_tuple(version):

    if not version:
        return None

    parts = version.strip().split(".")

    result = []

    for part in parts:

        if not part.isdigit():
            return None

        result.append(
            int(part)
        )

    return tuple(result)

def compare_versions(version1, version2):

    v1 = version_to_tuple(version1)
    v2 = version_to_tuple(version2)

    if v1 is None or v2 is None:
        return None

    length = max(
        len(v1),
        len(v2)
    )

    v1 = v1 + (0,) * (length - len(v1))
    v2 = v2 + (0,) * (length - len(v2))

    if v1 < v2:
        return -1

    if v1 > v2:
        return 1

    return 0

def is_cve_version_affected(software, cve_id):

    installed_version = software.get("DisplayVersion")
    display_name = normalize(software.get("DisplayName"))
    publisher = normalize(software.get("Publisher"))


    if not installed_version:
        return False

    affected_list = get_affected_products(
        cve_id
    )
    if not affected_list:
        return None

    found_unknown = False
    for affected in affected_list:
        affected_vendor = normalize(affected.get("vendor"))
        affected_product = normalize(affected.get("product"))


        start_including = affected.get("version_start_including")
        start_excluding = affected.get("version_start_excluding")
        end_including = affected.get("version_end_including")
        end_excluding = affected.get("version_end_excluding")

        cpe_version = affected.get("version")
        cpe_update = affected.get("update_version")

        has_version_range = any([
            start_including,
            start_excluding,
            end_including,
            end_excluding
        ])


        vendor_match = (
            affected_vendor == publisher
            or affected_vendor in publisher
            or publisher in affected_vendor
        )

        if not vendor_match:
            continue

        product_words = set(
            affected_product.split()
        )

        display_words = set(
            display_name.split()
        )

        product_match = (
            product_words
            and product_words.issubset(display_words)
        )

        if not product_match:
            continue


        if cpe_version and cpe_version != "*":
            expected_version = cpe_version

            if cpe_update and cpe_update not in ("*", "-"):
                expected_version += cpe_update

            if installed_version.lower() == expected_version.lower():
                return True

            continue

        if start_including:
            result = compare_versions(installed_version, start_including)
            if result is None:
                found_unknown = True
                continue
            if result < 0:
                continue

        if start_excluding:
            result = compare_versions(installed_version, start_excluding)
            if result is None:
                found_unknown = True
                continue 
            if  result <= 0:
                continue

        if end_including:
            result = compare_versions(installed_version, end_including)
            if result is None:
                found_unknown = True
                continue
            if result > 0:
                continue

        if end_excluding:
            result = compare_versions(installed_version, end_excluding)
            if result is None:
                found_unknown = True
                continue
            if result >= 0:
                continue
        if ((not cpe_version or cpe_version == "*")and not has_version_range):
            found_unknown = True
            continue
        
        return True
    if found_unknown:
        return None

    return False

def is_match(software, kev):

    cve_id, vendor, product, vuln_name, date_added = kev

    display_name = normalize(
        software.get("DisplayName")
    )

    publisher = normalize(
        software.get("Publisher")
    )

    vendor = normalize(vendor)
    product = normalize(product)

    if not display_name or not publisher:
        return False

    if not vendor or not product:
        return False

    vendor_match = (
        vendor == publisher
        or vendor in publisher
        or publisher in vendor
    )

    if not vendor_match:
        return False

    if product == vendor:
        return False

    product_words = set(
        product.split()
    )

    display_words = set(
        display_name.split()
    )

    product_match = (
        product_words
        and product_words.issubset(display_words)
    )

    if not product_match:
        return False


    version_match = is_cve_version_affected(
        software,
        cve_id
    )

    if version_match is False:
        return False

    return True

def get_kev_data():

    conn = connect_db()

    try:

        with conn.cursor() as cur:

            cur.execute(
                """
                SELECT
                    cve_id,
                    vendor_project,
                    product,
                    vulnerability_name,
                    date_added
                FROM cisa_kev
                """
            )

            kev_list = cur.fetchall()

    finally:

        conn.close()

    return kev_list

def compare_software(software_data):

    kev_list = get_kev_data()

    print(
        f"共讀取 {len(software_data)} 個已安裝項目",
        flush=True
    )

    print(
        f"共讀取 {len(kev_list)} 筆 CISA KEV",
        flush=True
    )

    matches = []

    for software in software_data:

        for kev in kev_list:

            if is_match(
                software,
                kev
            ):

                cve_id, vendor, product, vuln_name, date_added = kev

                matches.append(
                    {
                        "software_name": software.get(
                            "DisplayName"
                        ),

                        "software_version": software.get(
                            "DisplayVersion"
                        ),

                        "publisher": software.get(
                            "Publisher"
                        ),

                        "cve_id": cve_id,

                        "vendor": vendor,

                        "product": product,

                        "vulnerability_name": vuln_name,

                        "date_added": date_added
                    }
                )

    print(
        f"總共找到 {len(matches)} 筆可能符合的漏洞",
        flush=True
    )

    return matches