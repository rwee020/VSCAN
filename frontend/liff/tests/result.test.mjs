import assert from "node:assert/strict";

const result = await import(new URL("../js/result.js", import.meta.url));

const rows = result.parseResultItems([
    {
        cid: 8,
        class_name: "Result",
        oid: 23,
        name: "Google Chrome",
        object_type: "software",
        entity_data: {
            version: "119.0.0.0",
            cve_id: "CVE-2024-0519",
            status: "affected",
        },
    },
    {
        cid: 8,
        class_name: "Result",
        oid: 23,
        name: "Google Chrome",
        object_type: "software",
        entity_data: {
            version: "119.0.0.0",
            cve_id: "CVE-2024-9999",
            status: "unaffected",
        },
    },
    {
        cid: 8,
        class_name: "Result",
        oid: 24,
        name: "Firefox",
        object_type: "software",
        entity_data: {
            version: "120.0",
            cve_id: "CVE-2024-1000",
            status: "unknown",
        },
    },
    {
        cid: 8,
        class_name: "Result",
        oid: 24,
        name: "Firefox",
        object_type: "software",
        entity_data: {
            version: "120.0",
            cve_id: "CVE-2024-1001",
            status: "conflict",
        },
    },
]);

assert.equal(rows.length, 4);
assert.deepEqual(
    rows.map((row) => row.status),
    ["affected", "unaffected", "unknown", "conflict"],
);
assert.equal(rows[0].name, "Google Chrome");
assert.equal(rows[0].version, "119.0.0.0");
assert.equal(rows[0].cveId, "CVE-2024-0519");
assert.equal(rows[0].status, "affected");
assert.equal(rows[1].cveId, "CVE-2024-9999");
assert.equal(result.getResultStatus("affected").label, "潛在漏洞");
assert.equal(result.getResultStatus("unaffected").label, "版本不受影響");
assert.equal(result.getResultStatus("unknown").label, "無法判定");
assert.equal(result.getResultStatus("conflict").label, "判定衝突");

assert.deepEqual(
    result.filterResultItems(rows, "chrome", "all").map((row) => row.cveId),
    ["CVE-2024-0519", "CVE-2024-9999"],
);
assert.deepEqual(
    result.filterResultItems(rows, "119", "affected").map((row) => row.cveId),
    ["CVE-2024-0519"],
);
assert.deepEqual(
    result.filterResultItems(rows, "CVE-2024-9999", "unaffected").map((row) => row.cveId),
    ["CVE-2024-9999"],
);
assert.deepEqual(
    result.filterResultItems(rows, "chrome", "unknown"),
    [],
);

assert.deepEqual(
    result.parseResultItems([
        {
            name: null,
            entity_data: {
                version: null,
                cve_id: null,
                status: null,
            },
        },
    ]),
    [{
        name: "—",
        version: "—",
        cveId: "—",
        status: "unknown",
    }],
);
assert.deepEqual(result.parseResultItems([]), []);
assert.throws(
    () => result.parseResultItems([{ entity_data: [] }]),
    /Result 資料格式不正確/,
);

let requestedPath = "";
const loadedRows = await result.loadResultItems(
    8,
    async (path) => {
        requestedPath = path;
        return {
            status: 200,
            ok: true,
            json: async () => [],
        };
    },
    async () => false,
    () => true,
);
assert.deepEqual(loadedRows, []);
assert.equal(requestedPath, "co/8");

await assert.rejects(
    result.loadResultItems(
        8,
        async () => ({ status: 401, ok: false }),
        async () => false,
        () => true,
    ),
    /登入憑證已失效/,
);
await assert.rejects(
    result.loadResultItems(
        8,
        async () => ({ status: 403, ok: false }),
        async () => false,
        () => true,
    ),
    /沒有權限/,
);
await assert.rejects(
    result.loadResultItems(
        8,
        async () => ({ status: 503, ok: false }),
        async () => false,
        () => true,
    ),
    /暫時無法使用/,
);

let current = true;
let resolveResponse;
const pendingResponse = new Promise((resolve) => {
    resolveResponse = resolve;
});
const staleLoad = result.loadResultItems(
    8,
    () => pendingResponse,
    async () => false,
    () => current,
);
current = false;
resolveResponse({
    status: 200,
    ok: true,
    json: async () => [],
});
assert.equal(await staleLoad, null);

console.log("result frontend tests passed");
