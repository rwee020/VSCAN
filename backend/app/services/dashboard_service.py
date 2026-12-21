from typing import Any


def fetch_dashboard(
    cursor: Any,
    member_oid: int,
) -> dict[str, Any]:
    cursor.execute(
        """
        SELECT
            device_oid,
            device_name,
            software_count,
            affected_count
        FROM public.vd_dashboard
        WHERE member_oid = %s
        ORDER BY device_oid;
        """,
        (member_oid,),
    )
    device_rows = cursor.fetchall()

    cursor.execute(
        """
        SELECT DISTINCT
            d.device_oid,
            d.device_name,
            r.software_oid,
            r.software_name,
            r.version,
            r.vulnerability_oid,
            r.cve_id,
            r.status,
            r.last_checked_at
        FROM public.vd_dashboard AS d
        JOIN public.vd_device_software AS ds
            ON ds.device_oid = d.device_oid
        JOIN public.vd_result AS r
            ON r.software_oid = ds.software_oid
        WHERE d.member_oid = %s
            AND r.status = 'affected'
        ORDER BY
            r.last_checked_at DESC NULLS LAST,
            d.device_oid,
            r.software_oid,
            r.vulnerability_oid;
        """,
        (member_oid,),
    )
    affected_rows = cursor.fetchall()

    return {
        "summary": {
            "device_count": len(device_rows),
            "software_count": sum(row[2] for row in device_rows),
            "affected_count": sum(row[3] for row in device_rows),
            "affected_device_count": sum(
                1 for row in device_rows if row[3] > 0
            ),
        },
        "affected_results": [
            {
                "device_oid": row[0],
                "device_name": row[1],
                "software_oid": row[2],
                "software_name": row[3],
                "version": row[4],
                "vulnerability_oid": row[5],
                "cve_id": row[6],
                "status": row[7],
                "last_checked_at": row[8],
            }
            for row in affected_rows
        ],
        "devices": [
            {
                "device_oid": row[0],
                "device_name": row[1],
                "software_count": row[2],
                "affected_count": row[3],
            }
            for row in device_rows
        ],
    }
