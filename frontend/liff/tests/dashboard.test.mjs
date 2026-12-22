import assert from "node:assert/strict";

const dashboard = await import(new URL("../js/dashboard.js", import.meta.url));

const parsed = dashboard.parseDashboardData({
    summary: {
        device_count: 2,
        software_count: 21,
        affected_count: 3,
        affected_device_count: 2,
    },
    affected_results: [
        {
            device_oid: 20,
            device_name: "PC1",
            software_oid: 100,
            software_name: "Discord",
            version: "1.0",
            vulnerability_oid: 501,
            cve_id: "CVE-2025-0001",
            status: "affected",
            last_checked_at: "2026-12-20T10:00:00Z",
        },
        {
            device_oid: 20,
            device_name: "PC1",
            software_oid: 100,
            software_name: "Discord",
            version: "1.0",
            vulnerability_oid: 502,
            cve_id: "CVE-2025-0002",
            status: "affected",
            last_checked_at: "2026-12-19T10:00:00Z",
        },
        {
            device_oid: 21,
            device_name: "PC2",
            software_oid: 100,
            software_name: "Discord",
            version: "1.0",
            vulnerability_oid: 501,
            cve_id: "CVE-2025-0001",
            status: "affected",
            last_checked_at: "2026-12-18T10:00:00Z",
        },
    ],
    devices: [
        {
            device_oid: 20,
            device_name: "PC1",
            software_count: 14,
            affected_count: 2,
        },
        {
            device_oid: 21,
            device_name: "PC2",
            software_count: 7,
            affected_count: 1,
        },
    ],
});

assert.deepEqual(parsed.summary, {
    device_count: 2,
    software_count: 21,
    affected_count: 3,
    affected_device_count: 2,
});
assert.deepEqual(
    parsed.affected_results.map((row) => [
        row.device_oid,
        row.software_oid,
        row.vulnerability_oid,
    ]),
    [
        [20, 100, 501],
        [20, 100, 502],
        [21, 100, 501],
    ],
);

const noDevices = dashboard.parseDashboardData({
    summary: {
        device_count: 0,
        software_count: 0,
        affected_count: 0,
        affected_device_count: 0,
    },
    affected_results: [],
    devices: [],
});
assert.deepEqual(noDevices.devices, []);
assert.equal(noDevices.summary.affected_count, 0);

const noAffected = dashboard.parseDashboardData({
    summary: {
        device_count: 1,
        software_count: 0,
        affected_count: 0,
        affected_device_count: 0,
    },
    affected_results: [],
    devices: [
        {
            device_oid: 20,
            device_name: "PC1",
            software_count: 0,
            affected_count: 0,
        },
    ],
});
assert.equal(noAffected.devices.length, 1);
assert.equal(noAffected.devices[0].software_count, 0);

assert.throws(
    () => dashboard.parseDashboardData({
        summary: {
            device_count: "2",
            software_count: 21,
            affected_count: 3,
            affected_device_count: 2,
        },
        affected_results: [],
        devices: [],
    }),
    /Dashboard 資料格式不正確/,
);

let requestedPath = "";
const loaded = await dashboard.loadDashboardData(
    async (path) => {
        requestedPath = path;
        return {
            status: 200,
            ok: true,
            json: async () => ({
                summary: {
                    device_count: 0,
                    software_count: 0,
                    affected_count: 0,
                    affected_device_count: 0,
                },
                affected_results: [],
                devices: [],
            }),
        };
    },
    async () => false,
    () => true,
);
assert.equal(requestedPath, "dashboard");
assert.equal(loaded.summary.device_count, 0);

await assert.rejects(
    dashboard.loadDashboardData(
        async () => ({ status: 503, ok: false }),
        async () => false,
        () => true,
    ),
    /暫時無法使用/,
);
await assert.rejects(
    dashboard.loadDashboardData(
        async () => {
            throw new Error("network");
        },
        async () => false,
        () => true,
    ),
    /無法連線/,
);
await assert.rejects(
    dashboard.loadDashboardData(
        async () => ({
            status: 200,
            ok: true,
            json: async () => ({ summary: {} }),
        }),
        async () => false,
        () => true,
    ),
    /資料格式不正確/,
);

let current = true;
let resolveResponse;
const pendingResponse = new Promise((resolve) => {
    resolveResponse = resolve;
});
const staleLoad = dashboard.loadDashboardData(
    () => pendingResponse,
    async () => false,
    () => current,
);
current = false;
resolveResponse({
    status: 200,
    ok: true,
    json: async () => ({
        summary: {
            device_count: 0,
            software_count: 0,
            affected_count: 0,
            affected_device_count: 0,
        },
        affected_results: [],
        devices: [],
    }),
});
assert.equal(await staleLoad, null);

console.log("dashboard frontend tests passed");
