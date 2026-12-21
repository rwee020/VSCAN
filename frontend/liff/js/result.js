import { createElement, displayValue } from "./software.js";

const statusDefinitions = {
    affected: {
        label: "潛在漏洞",
        className: "result-status-affected",
    },
    unaffected: {
        label: "版本不受影響",
        className: "result-status-unaffected",
    },
    unknown: {
        label: "無法判定",
        className: "result-status-unknown",
    },
    conflict: {
        label: "判定衝突",
        className: "result-status-conflict",
    },
};

function optionalText(value) {
    return value === null || value === undefined || typeof value === "string";
}

export function parseResultItems(items) {
    if (!Array.isArray(items)) {
        throw new Error("Result 資料格式不正確。");
    }

    return items.map((item) => {
        if (
            !item
            || typeof item !== "object"
            || Array.isArray(item)
            || !optionalText(item.name)
        ) {
            throw new Error("Result 資料格式不正確。");
        }

        const entityData = item.entity_data;
        if (
            entityData !== null
            && entityData !== undefined
            && (
                !entityData
                || typeof entityData !== "object"
                || Array.isArray(entityData)
            )
        ) {
            throw new Error("Result 資料格式不正確。");
        }

        const version = entityData?.version;
        const cveId = entityData?.cve_id;
        const status = entityData?.status;
        if (
            !optionalText(version)
            || !optionalText(cveId)
            || !optionalText(status)
        ) {
            throw new Error("Result 資料格式不正確。");
        }

        const normalizedStatus = typeof status === "string"
            ? status.trim().toLowerCase()
            : "";
        return {
            name: displayValue(item.name),
            version: displayValue(version),
            cveId: displayValue(cveId),
            status: statusDefinitions[normalizedStatus] ? normalizedStatus : "unknown",
        };
    });
}

export function getResultStatus(status) {
    return statusDefinitions[status] || statusDefinitions.unknown;
}

export function filterResultItems(rows, query, status) {
    const normalizedQuery = typeof query === "string"
        ? query.trim().toLocaleLowerCase()
        : "";
    return rows.filter((row) => {
        if (status !== "all" && row.status !== status) {
            return false;
        }
        if (!normalizedQuery) {
            return true;
        }
        return [row.name, row.version, row.cveId].some((value) =>
            value.toLocaleLowerCase().includes(normalizedQuery),
        );
    });
}

function createStatusBadge(status) {
    const definition = getResultStatus(status);
    const badge = createElement(
        "span",
        `result-status ${definition.className}`,
        definition.label,
    );
    badge.setAttribute("aria-label", `比對狀態：${definition.label}`);
    return badge;
}

function createStateRow(text) {
    const row = createElement("tr", "result-state-row");
    const cell = createElement("td", "result-empty", text);
    cell.colSpan = 4;
    row.append(cell);
    return row;
}

function createResultPage(rows) {
    const page = createElement("section", "result-page");
    const toolbar = createElement("div", "result-toolbar");
    const heading = createElement("div", "result-heading");
    heading.append(createElement("h2", "", "比對結果"));
    const count = createElement("span", "result-count", `共 ${rows.length} 筆`);
    heading.append(count);

    const controls = createElement("div", "result-controls");
    const searchLabel = createElement("label", "result-search");
    searchLabel.append(createElement("span", "visually-hidden", "搜尋比對結果"));
    const searchInput = createElement("input");
    searchInput.type = "search";
    searchInput.placeholder = "搜尋軟體名稱、版本或 CVE ID";
    searchInput.autocomplete = "off";
    searchLabel.append(searchInput);

    const filterLabel = createElement("label", "result-filter");
    filterLabel.append(createElement("span", "visually-hidden", "篩選比對狀態"));
    const statusFilter = createElement("select");
    statusFilter.setAttribute("aria-label", "篩選比對狀態");
    [
        ["all", "所有狀態"],
        ["affected", "潛在漏洞"],
        ["unaffected", "版本不受影響"],
        ["unknown", "無法判定"],
        ["conflict", "判定衝突"],
    ].forEach(([value, label]) => {
        const option = createElement("option", "", label);
        option.value = value;
        statusFilter.append(option);
    });
    filterLabel.append(statusFilter);
    controls.append(searchLabel, filterLabel);
    toolbar.append(heading, controls);

    const scroll = createElement("div", "result-table-scroll");
    scroll.tabIndex = 0;
    scroll.setAttribute("role", "region");
    scroll.setAttribute("aria-label", "比對結果表格");

    const table = createElement("table", "result-table");
    table.setAttribute("aria-label", "比對結果");
    const tableHead = createElement("thead");
    const headerRow = createElement("tr");
    ["軟體名稱", "安裝版本", "CVE ID", "比對狀態"].forEach((label) => {
        headerRow.append(createElement("th", "", label));
    });
    tableHead.append(headerRow);
    const tableBody = createElement("tbody");
    table.append(tableHead, tableBody);
    scroll.append(table);
    page.append(toolbar, scroll);

    function renderRows() {
        const filteredRows = filterResultItems(
            rows,
            searchInput.value,
            statusFilter.value,
        );
        count.textContent = `共 ${filteredRows.length} 筆`;
        const bodyRows = filteredRows.map((row) => {
            const tableRow = createElement("tr");
            tableRow.append(
                createElement("td", "", row.name),
                createElement("td", "", row.version),
                createElement("td", "", row.cveId),
            );
            const statusCell = createElement("td");
            statusCell.append(createStatusBadge(row.status));
            tableRow.append(statusCell);
            return tableRow;
        });
        if (bodyRows.length === 0) {
            bodyRows.push(createStateRow(
                rows.length === 0
                    ? "尚無比對結果。"
                    : "沒有符合條件的比對結果。",
            ));
        }
        tableBody.replaceChildren(...bodyRows);
    }

    searchInput.addEventListener("input", renderRows);
    statusFilter.addEventListener("change", renderRows);
    renderRows();
    return page;
}

function renderState(container, text, className) {
    const state = createElement("div", `result-state ${className}`, text);
    state.setAttribute("role", "alert");
    container.replaceChildren(state);
}

export async function loadResultItems(
    cid,
    apiFetch,
    recoverInvalidAppToken,
    isCurrent,
) {
    let response;
    try {
        response = await apiFetch(`co/${cid}`);
    } catch {
        throw new Error("無法連線至 Result 資料服務，請稍後再試。");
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
        throw new Error("目前帳號沒有權限讀取此 Result 清單。");
    }
    if (response.status === 503) {
        throw new Error("Result 資料服務暫時無法使用，請稍後再試。");
    }
    if (response.status >= 500) {
        throw new Error("Result 資料服務暫時無法使用，請稍後再試。");
    }
    if (!response.ok) {
        throw new Error("無法載入 Result 清單，請稍後再試。");
    }

    let items;
    try {
        items = await response.json();
    } catch {
        throw new Error("Result 資料格式不正確。");
    }
    if (!isCurrent()) {
        return null;
    }
    return parseResultItems(items);
}

export async function renderResult(
    container,
    item,
    apiFetch,
    recoverInvalidAppToken,
    isCurrent = () => true,
) {
    renderState(container, "正在載入 Result 清單...", "result-loading");

    if (!Number.isSafeInteger(item?.cid) || item.cid <= 0) {
        renderState(container, "Result 分類資料不正確。", "result-error");
        return;
    }

    try {
        const rows = await loadResultItems(
            item.cid,
            apiFetch,
            recoverInvalidAppToken,
            isCurrent,
        );
        if (!isCurrent() || rows === null) {
            return;
        }
        container.replaceChildren(createResultPage(rows));
    } catch (error) {
        if (!isCurrent()) {
            return;
        }
        renderState(container, error.message, "result-error");
        console.error("Result load failed:", error);
    }
}
