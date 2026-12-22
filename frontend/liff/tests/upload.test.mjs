import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const source = await readFile(new URL("../js/upload.js", import.meta.url), "utf8");
const upload = await import(
    `data:text/javascript;base64,${Buffer.from(source).toString("base64")}`
);

const records = upload.parseUploadRecords([
    {
        log_id: 9,
        device_oid: 20,
        device_name: "PC1",
        uploadby: 42,
        uploader_name: null,
        file_name: "",
        file_size: 64,
        software_count: null,
        status: "processing",
        uploaded_at: null,
        processed_at: null,
    },
    {
        log_id: 10,
        device_oid: 20,
        device_name: "PC1",
        uploadby: 42,
        uploader_name: "Test Member",
        file_name: "software.json",
        file_size: 128,
        software_count: 14,
        status: "completed",
        uploaded_at: "2026-12-19T10:00:00Z",
        processed_at: "2026-12-19T10:01:00Z",
    },
]);

assert.equal(records.length, 2);
assert.equal(records[0].log_id, 10);
assert.equal(records[0].software_count, 14);
assert.equal(records[1].uploader_name, "—");
assert.equal(records[1].file_name, "—");
assert.equal(records[1].software_count, null);
assert.match(upload.formatTaipeiDateTime("2026-12-19T10:00:00Z"), /2026/);
assert.equal(upload.formatTaipeiDateTime(null), "—");
assert.equal(upload.formatTaipeiDateTime("invalid"), "—");
assert.deepEqual(
    upload.getUploadStatus("processing"),
    {
        label: "處理中",
        className: "upload-status-processing",
    },
);
assert.equal(upload.getUploadStatus("completed").label, "處理完成");
assert.equal(upload.getUploadStatus("failed").label, "處理失敗");

const summary = upload.summarizeUploadRecords([
    {
        log_id: 7,
        status: "completed",
        uploaded_at: "2026-12-18T10:00:00Z",
        software_count: 7,
    },
    {
        log_id: 9,
        status: "processing",
        uploaded_at: "2026-12-20T10:00:00Z",
        software_count: 20,
    },
    {
        log_id: 8,
        status: "completed",
        uploaded_at: "2026-12-19T10:00:00Z",
        software_count: 14,
    },
]);
assert.equal(summary.totalCount, 3);
assert.equal(summary.latestCompleted.uploaded_at, "2026-12-19T10:00:00Z");
assert.equal(summary.latestCompleted.software_count, 14);
assert.equal(
    upload.summarizeUploadRecords([
        {
            log_id: 9,
            status: "processing",
            uploaded_at: "2026-12-20T10:00:00Z",
            software_count: 20,
        },
    ]).latestCompleted,
    null,
);

let current = true;
let resolveResponse;
const pendingResponse = new Promise((resolve) => {
    resolveResponse = resolve;
});
const staleLoad = upload.loadUploadRecords(
    7,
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

let requestedPath = "";
const currentLoad = await upload.loadUploadRecords(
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
assert.deepEqual(currentLoad, []);
assert.equal(requestedPath, "uploads/8");

await assert.rejects(
    upload.loadUploadRecords(
        7,
        async () => ({ status: 401, ok: false }),
        async () => false,
        () => true,
    ),
    /登入憑證已失效/,
);
await assert.rejects(
    upload.loadUploadRecords(
        7,
        async () => ({ status: 403, ok: false }),
        async () => false,
        () => true,
    ),
    /沒有權限/,
);
await assert.rejects(
    upload.loadUploadRecords(
        7,
        async () => ({ status: 503, ok: false }),
        async () => false,
        () => true,
    ),
    /暫時無法使用/,
);

assert.throws(
    () => upload.parseUploadRecords([{ log_id: "10" }]),
    /上傳紀錄資料格式不正確/,
);

console.log("upload frontend tests passed");
