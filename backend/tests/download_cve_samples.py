
import json
import re
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

CVE_IDS = [
    "CVE-2024-0519",
    "CVE-2024-7592",
    "CVE-2024-21413",
    "CVE-2023-46805",
    "CVE-2023-4863",
    "CVE-2024-3094",
    "CVE-2024-6387",
    "CVE-2024-3400",
    "CVE-2024-1086",
    "CVE-2023-20593",
]

BASE_URL = (
    "https://raw.githubusercontent.com/"
    "CVEProject/cvelistV5/main/cves"
)

OUTPUT_DIR = Path(__file__).resolve().parents[1] / "data" / "cve_samples"


def get_cve_url(cve_id: str) -> str:
    match = re.fullmatch(r"CVE-(\d{4})-(\d{4,})", cve_id)

    if match is None:
        raise ValueError(f"不合法的 CVE ID：{cve_id}")

    year, number = match.groups()

    # CVE List 依每 1000 筆分一個資料夾
    folder = f"{int(number) // 1000}xxx"

    return f"{BASE_URL}/{year}/{folder}/{cve_id}.json"


def download_cve(cve_id: str) -> bool:
    url = get_cve_url(cve_id)

    request = Request(
        url,
        headers={"User-Agent": "VSCAN-CVE-Test/1.0"},
    )

    try:
        with urlopen(request, timeout=30) as response:
            data = json.load(response)

        actual_id = data.get("cveMetadata", {}).get("cveId")

        if actual_id != cve_id:
            raise ValueError(
                f"CVE ID 不一致：預期 {cve_id}，取得 {actual_id}"
            )

        file_path = OUTPUT_DIR / f"{cve_id}.json"

        with file_path.open("w", encoding="utf-8") as file:
            json.dump(data, file, ensure_ascii=False, indent=2)

        state = data.get("cveMetadata", {}).get("state", "UNKNOWN")
        print(f"[OK] {cve_id} ({state})")
        return True

    except (HTTPError, URLError, ValueError, OSError) as error:
        print(f"[ERROR] {cve_id}: {error}")
        return False


def main():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    success = 0

    for cve_id in CVE_IDS:
        if download_cve(cve_id):
            success += 1

        time.sleep(0.3)

    print(f"\n下載完成：{success}/{len(CVE_IDS)}")
    print(f"儲存位置：{OUTPUT_DIR}")


if __name__ == "__main__":
    main()
