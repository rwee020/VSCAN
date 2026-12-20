const statusLabels = {
    processing: "處理中",
    completed: "處理完成",
    failed: "處理失敗",
};

function createElement(tagName, className, text) {
    const element = document.createElement(tagName);
    if (className) {
        element.className = className;
    }
    if (text !== undefined) {
        element.textContent = text;
    }
    return element;
}

function displayText(value) {
    if (typeof value !== "string" || !value.trim()) {
        return "—";
    }
    return value.trim();
}

function displayCount(value) {
    return Number.isSafeInteger(value) && value >= 0 ? String(value) : "—";
}

function isOptionalText(value) {
    return value === null || typeof value === "string";
}

function isOptionalSafeInteger(value) {
    return value === null
        || (Number.isSafeInteger(value) && value >= 0);
}

export function parseUploadRecords(items) {
    if (!Array.isArray(items)) {
        throw new Error("上傳紀錄資料格式不正確。");
    }

    return items.map((item) => {
        if (
            !item
            || typeof item !== "object"
            || Array.isArray(item)
            || !Number.isSafeInteger(item.log_id)
            || item.log_id <= 0
            || !Number.isSafeInteger(item.device_oid)
            || item.device_oid <= 0
            || !Number.isSafeInteger(item.uploadby)
            || item.uploadby <= 0
            || !isOptionalText(item.device_name)
            || !isOptionalText(item.uploader_name)
            || !isOptionalText(item.file_name)
            || !isOptionalSafeInteger(item.file_size)
            || !isOptionalSafeInteger(item.software_count)
            || !isOptionalText(item.status)
            || !isOptionalText(item.uploaded_at)
            || !isOptionalText(item.processed_at)
        ) {
            throw new Error("上傳紀錄資料格式不正確。");
        }

        return {
            log_id: item.log_id,
            device_name: displayText(item.device_name),
            uploader_name: displayText(item.uploader_name),
            file_name: displayText(item.file_name),
            software_count: item.software_count,
            status: item.status,
            uploaded_at: item.uploaded_at,
        };
    }).sort((first, second) => {
        const firstTimestamp = first.uploaded_at
            ? Date.parse(first.uploaded_at)
            : Number.NaN;
        const secondTimestamp = second.uploaded_at
            ? Date.parse(second.uploaded_at)
            : Number.NaN;
        if (!Number.isNaN(firstTimestamp) && !Number.isNaN(secondTimestamp)) {
            return secondTimestamp - firstTimestamp
                || second.log_id - first.log_id;
        }
        if (!Number.isNaN(firstTimestamp)) {
            return -1;
        }
        if (!Number.isNaN(secondTimestamp)) {
            return 1;
        }
        return second.log_id - first.log_id;
    });
}

export function formatTaipeiDateTime(value) {
    if (typeof value !== "string" || !value.trim()) {
        return "—";
    }

    const date = new Date(value);
    if (Number.isNaN(date.getTime())) {
        return "—";
    }

    try {
        return new Intl.DateTimeFormat("zh-TW", {
            timeZone: "Asia/Taipei",
            year: "numeric",
            month: "2-digit",
            day: "2-digit",
            hour: "2-digit",
            minute: "2-digit",
            second: "2-digit",
            hour12: false,
        }).format(date);
    } catch {
        return "—";
    }
}

function latestCompletedRecord(records) {
    let latest = null;
    let latestTimestamp = -Infinity;

    records.forEach((record) => {
        if (record.status !== "completed") {
            return;
        }
        const timestamp = record.uploaded_at
            ? Date.parse(record.uploaded_at)
            : Number.NaN;
        if (
            latest === null
            || (!Number.isNaN(timestamp) && timestamp > latestTimestamp)
            || (
                timestamp === latestTimestamp
                && record.log_id > latest.log_id
            )
        ) {
            latest = record;
            latestTimestamp = Number.isNaN(timestamp) ? -Infinity : timestamp;
        }
    });

    return latest;
}

export function summarizeUploadRecords(records) {
    const latestCompleted = latestCompletedRecord(records);
    return {
        totalCount: records.length,
        latestCompleted: latestCompleted
            ? {
                uploaded_at: latestCompleted.uploaded_at,
                software_count: latestCompleted.software_count,
            }
            : null,
    };
}

export function getUploadStatus(status) {
    const normalizedStatus = typeof status === "string"
        ? status.trim().toLowerCase()
        : "";
    return {
        label: statusLabels[normalizedStatus] || "—",
        className: `upload-status-${normalizedStatus || "unknown"}`,
    };
}

function createSummaryCard(label, value, detail) {
    const card = createElement("article", "upload-summary-card");
    card.append(createElement("span", "upload-summary-label", label));
    card.append(createElement("strong", "upload-summary-value", value));
    if (detail) {
        card.append(createElement("span", "upload-summary-detail", detail));
    }
    return card;
}

function createStatusBadge(status) {
    const { label, className } = getUploadStatus(status);
    const badge = createElement(
        "span",
        `upload-status ${className}`,
        label,
    );
    badge.setAttribute("aria-label", `處理狀態：${label}`);
    return badge;
}

function createStateRow(text) {
    const row = createElement("tr", "upload-state-row");
    const cell = createElement("td", "upload-empty", text);
    cell.colSpan = 5;
    row.append(cell);
    return row;
}

function createUploadPage(records, deviceName) {
    const page = createElement("section", "upload-page");
    const summaryData = summarizeUploadRecords(records);
    const latestCompleted = summaryData.latestCompleted;

    const summary = createElement("div", "upload-summary");
    summary.append(createSummaryCard(
        "目前設備",
        displayText(deviceName),
    ));
    summary.append(createSummaryCard(
        "最近成功上傳",
        latestCompleted
            ? formatTaipeiDateTime(latestCompleted.uploaded_at)
            : "尚未成功上傳",
    ));
    summary.append(createSummaryCard(
        "最近軟體筆數",
        latestCompleted
            ? displayCount(latestCompleted.software_count)
            : "—",
    ));
    summary.append(createSummaryCard(
        "上傳紀錄總數",
        String(summaryData.totalCount),
        "筆",
    ));

    const history = createElement("section", "upload-history");
    history.append(createElement("h2", "upload-history-title", "上傳歷史紀錄"));

    const scroll = createElement("div", "upload-table-scroll");
    scroll.tabIndex = 0;
    scroll.setAttribute("role", "region");
    scroll.setAttribute("aria-label", "上傳歷史紀錄表格");

    const table = createElement("table", "upload-table");
    table.setAttribute("aria-label", "上傳歷史紀錄");
    const tableHead = createElement("thead");
    const headerRow = createElement("tr");
    ["上傳時間", "檔案名稱", "上傳者", "軟體筆數", "處理狀態"].forEach((label) => {
        headerRow.append(createElement("th", "", label));
    });
    tableHead.append(headerRow);

    const tableBody = createElement("tbody");
    if (records.length === 0) {
        tableBody.append(createStateRow("尚無上傳紀錄。"));
    } else {
        records.forEach((record) => {
            const row = createElement("tr");
            row.append(createElement("td", "", formatTaipeiDateTime(record.uploaded_at)));
            row.append(createElement("td", "upload-file-name", record.file_name));
            row.append(createElement("td", "", record.uploader_name));
            row.append(createElement("td", "", displayCount(record.software_count)));
            const statusCell = createElement("td");
            statusCell.append(createStatusBadge(record.status));
            row.append(statusCell);
            tableBody.append(row);
        });
    }

    table.append(tableHead, tableBody);
    scroll.append(table);
    history.append(scroll);
    page.append(summary, history);
    return page;
}

function renderState(container, text, className) {
    const state = createElement("div", `upload-state ${className}`, text);
    state.setAttribute("role", "alert");
    container.replaceChildren(state);
}

export async function loadUploadRecords(
    cid,
    apiFetch,
    recoverInvalidAppToken,
    isCurrent,
) {
    let response;
    try {
        response = await apiFetch(`uploads/${cid}`);
    } catch {
        throw new Error("無法連線至上傳紀錄服務，請稍後再試。");
    }

    if (!isCurrent()) {
        return null;
    }

    if (response.status === 401) {
        const recoveryStarted = await recoverInvalidAppToken();
        if (!isCurrent()) {
            return null;
        }
        if (recoveryStarted) {
            throw new Error("登入憑證已失效，正在重新登入...");
        }
        throw new Error("登入憑證已失效，請重新登入後再試。");
    }
    if (response.status === 403) {
        throw new Error("目前帳號沒有權限讀取此上傳紀錄。");
    }
    if (response.status === 503) {
        throw new Error("上傳紀錄服務暫時無法使用，請稍後再試。");
    }
    if (response.status >= 500) {
        throw new Error("上傳紀錄服務暫時無法使用，請稍後再試。");
    }
    if (!response.ok) {
        throw new Error("無法載入上傳紀錄，請稍後再試。");
    }

    let items;
    try {
        items = await response.json();
    } catch {
        throw new Error("上傳紀錄資料格式不正確。");
    }
    if (!isCurrent()) {
        return null;
    }
    return parseUploadRecords(items);
}

export async function renderUpload(
    container,
    item,
    apiFetch,
    recoverInvalidAppToken,
    isCurrent = () => true,
) {
    renderState(container, "正在載入上傳紀錄...", "upload-loading");

    if (!Number.isSafeInteger(item?.cid) || item.cid <= 0) {
        renderState(container, "Upload 分類資料不正確。", "upload-error");
        return;
    }

    try {
        const records = await loadUploadRecords(
            item.cid,
            apiFetch,
            recoverInvalidAppToken,
            isCurrent,
        );
        if (!isCurrent() || records === null) {
            return;
        }
        container.replaceChildren(createUploadPage(records, item.deviceName));
    } catch (error) {
        if (!isCurrent()) {
            return;
        }
        renderState(container, error.message, "upload-error");
        console.error("Upload records load failed:", error);
    }
}
