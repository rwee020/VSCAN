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
    return typeof value === "string" && value.trim() ? value.trim() : "—";
}

function isSafeCount(value) {
    return Number.isSafeInteger(value) && value >= 0;
}

function isPositiveOid(value) {
    return Number.isSafeInteger(value) && value > 0;
}

function isOptionalText(value) {
    return value === null || typeof value === "string";
}

function parseSummary(summary) {
    if (
        !summary
        || typeof summary !== "object"
        || Array.isArray(summary)
        || !isSafeCount(summary.device_count)
        || !isSafeCount(summary.software_count)
        || !isSafeCount(summary.affected_count)
        || !isSafeCount(summary.affected_device_count)
    ) {
        throw new Error("Dashboard 資料格式不正確。");
    }

    return {
        device_count: summary.device_count,
        software_count: summary.software_count,
        affected_count: summary.affected_count,
        affected_device_count: summary.affected_device_count,
    };
}

function parseAffectedResults(items) {
    if (!Array.isArray(items)) {
        throw new Error("Dashboard 資料格式不正確。");
    }

    return items.map((item) => {
        if (
            !item
            || typeof item !== "object"
            || Array.isArray(item)
            || !isPositiveOid(item.device_oid)
            || !isPositiveOid(item.software_oid)
            || !isPositiveOid(item.vulnerability_oid)
            || !isOptionalText(item.device_name)
            || !isOptionalText(item.software_name)
            || !isOptionalText(item.version)
            || !isOptionalText(item.cve_id)
            || typeof item.status !== "string"
            || !isOptionalText(item.last_checked_at)
        ) {
            throw new Error("Dashboard 資料格式不正確。");
        }

        return {
            device_oid: item.device_oid,
            device_name: displayText(item.device_name),
            software_oid: item.software_oid,
            software_name: displayText(item.software_name),
            version: displayText(item.version),
            vulnerability_oid: item.vulnerability_oid,
            cve_id: displayText(item.cve_id),
            status: item.status,
            last_checked_at: item.last_checked_at,
        };
    });
}

function parseDevices(items) {
    if (!Array.isArray(items)) {
        throw new Error("Dashboard 資料格式不正確。");
    }

    return items.map((item) => {
        if (
            !item
            || typeof item !== "object"
            || Array.isArray(item)
            || !isPositiveOid(item.device_oid)
            || !isOptionalText(item.device_name)
            || !isSafeCount(item.software_count)
            || !isSafeCount(item.affected_count)
        ) {
            throw new Error("Dashboard 資料格式不正確。");
        }

        return {
            device_oid: item.device_oid,
            device_name: displayText(item.device_name),
            software_count: item.software_count,
            affected_count: item.affected_count,
        };
    });
}

export function parseDashboardData(data) {
    if (
        !data
        || typeof data !== "object"
        || Array.isArray(data)
    ) {
        throw new Error("Dashboard 資料格式不正確。");
    }

    return {
        summary: parseSummary(data.summary),
        affected_results: parseAffectedResults(data.affected_results),
        devices: parseDevices(data.devices),
    };
}

export async function loadDashboardData(
    apiFetch,
    recoverInvalidAppToken,
    isCurrent = () => true,
) {
    let response;
    try {
        response = await apiFetch("dashboard");
    } catch {
        throw new Error("無法連線至 Dashboard 資料服務，請稍後再試。");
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
        throw new Error("目前帳號沒有權限讀取 Dashboard。");
    }
    if (response.status === 503) {
        throw new Error("Dashboard 資料服務暫時無法使用，請稍後再試。");
    }
    if (response.status >= 500) {
        throw new Error("Dashboard 資料服務暫時無法使用，請稍後再試。");
    }
    if (!response.ok) {
        throw new Error("無法載入 Dashboard，請稍後再試。");
    }

    let data;
    try {
        data = await response.json();
    } catch {
        throw new Error("Dashboard 資料格式不正確。");
    }
    if (!isCurrent()) {
        return null;
    }
    return parseDashboardData(data);
}

function createSummaryCard(label, value, unit, warning) {
    const card = createElement(
        "article",
        `dashboard-summary-card${warning ? " dashboard-summary-warning" : ""}`,
    );
    card.append(createElement("span", "dashboard-summary-label", label));
    const valueRow = createElement("div", "dashboard-summary-value-row");
    valueRow.append(createElement("strong", "dashboard-summary-value", String(value)));
    valueRow.append(createElement("span", "dashboard-summary-unit", unit));
    card.append(valueRow);
    return card;
}

function createSummary(summary) {
    const section = createElement("section", "dashboard-section");
    section.append(createElement("h2", "dashboard-section-title", "安全概況"));
    const grid = createElement("div", "dashboard-summary-grid");
    grid.append(
        createSummaryCard("已登錄設備", summary.device_count, "台", false),
        createSummaryCard("已安裝軟體", summary.software_count, "項", false),
        createSummaryCard(
            "潛在漏洞",
            summary.affected_count,
            "筆",
            summary.affected_count > 0,
        ),
        createSummaryCard(
            "受影響設備",
            summary.affected_device_count,
            "台",
            summary.affected_device_count > 0,
        ),
    );
    section.append(grid);
    return section;
}

function createEmptyRow(text, columns) {
    const row = createElement("tr", "dashboard-state-row");
    const cell = createElement("td", "dashboard-empty", text);
    cell.colSpan = columns;
    row.append(cell);
    return row;
}

function createTableSection(title, ariaLabel, headers, rows, emptyText) {
    const section = createElement("section", "dashboard-section");
    section.append(createElement("h2", "dashboard-section-title", title));
    const scroll = createElement("div", "dashboard-table-scroll");
    scroll.tabIndex = 0;
    scroll.setAttribute("role", "region");
    scroll.setAttribute("aria-label", ariaLabel);
    const table = createElement("table", "dashboard-table");
    table.setAttribute("aria-label", ariaLabel);
    const head = createElement("thead");
    const headerRow = createElement("tr");
    headers.forEach((header) => headerRow.append(createElement("th", "", header)));
    head.append(headerRow);
    const body = createElement("tbody");
    if (rows.length === 0) {
        body.append(createEmptyRow(emptyText, headers.length));
    } else {
        rows.forEach((rowValues) => {
            const row = createElement("tr");
            rowValues.forEach((value) => row.append(createElement("td", "", value)));
            body.append(row);
        });
    }
    table.append(head, body);
    scroll.append(table);
    section.append(scroll);
    return section;
}

function createAffectedSection(results) {
    return createTableSection(
        "潛在漏洞清單",
        "潛在漏洞清單",
        ["設備名稱", "軟體名稱", "安裝版本", "CVE 編號"],
        results.map((result) => [
            result.device_name,
            result.software_name,
            result.version,
            result.cve_id,
        ]),
        "目前沒有偵測到符合版本影響條件的漏洞",
    );
}

function createDevicesSection(devices) {
    const section = createElement("section", "dashboard-section");
    section.append(createElement("h2", "dashboard-section-title", "設備概況"));
    const scroll = createElement("div", "dashboard-table-scroll");
    scroll.tabIndex = 0;
    scroll.setAttribute("role", "region");
    scroll.setAttribute("aria-label", "設備概況");
    const table = createElement("table", "dashboard-table dashboard-device-table");
    table.setAttribute("aria-label", "設備概況");
    const head = createElement("thead");
    const headerRow = createElement("tr");
    ["設備名稱", "已安裝軟體", "潛在漏洞"].forEach((header) =>
        headerRow.append(createElement("th", "", header)),
    );
    head.append(headerRow);
    const body = createElement("tbody");
    if (devices.length === 0) {
        body.append(createEmptyRow("尚未新增設備", 3));
    } else {
        devices.forEach((device) => {
            const row = createElement("tr");
            row.append(createElement("td", "", device.device_name));
            row.append(createElement("td", "", String(device.software_count)));
            const affectedCell = createElement(
                "td",
                device.affected_count > 0 ? "dashboard-warning-text" : "",
                String(device.affected_count),
            );
            row.append(affectedCell);
            body.append(row);
        });
    }
    table.append(head, body);
    scroll.append(table);
    section.append(scroll);
    return section;
}

function createDashboardPage(data) {
    const page = createElement("div", "dashboard-page");
    page.append(
        createSummary(data.summary),
        createAffectedSection(data.affected_results),
        createDevicesSection(data.devices),
    );
    return page;
}

function renderState(container, text, className) {
    const state = createElement("div", `dashboard-state ${className}`, text);
    state.setAttribute("role", "alert");
    container.replaceChildren(state);
}

export async function renderDashboard(
    container,
    apiFetch,
    recoverInvalidAppToken,
    isCurrent = () => true,
) {
    renderState(container, "正在載入 Dashboard...", "dashboard-loading");

    try {
        const data = await loadDashboardData(
            apiFetch,
            recoverInvalidAppToken,
            isCurrent,
        );
        if (!isCurrent() || data === null) {
            return;
        }
        container.replaceChildren(createDashboardPage(data));
    } catch (error) {
        if (!isCurrent()) {
            return;
        }
        renderState(container, error.message, "dashboard-error");
        console.error("Dashboard load failed:", error);
    }
}
