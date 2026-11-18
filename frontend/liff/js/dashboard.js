const statusLabels = {
    match: "符合漏洞影響條件",
    suspected: "疑似受影響",
    not_match: "不符合已知影響條件",
    unknown: "無法判定"
};

// 統一建立 DOM 元素，並可選擇設定樣式類別與文字。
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

// 建立含標題及選填說明文字的儀表板區塊。
function createSection(title, note) {
    const section = createElement("section", "dashboard-section");
    const heading = createElement("div", "section-heading");
    heading.append(createElement("h2", "", title));
    if (note) {
        heading.append(createElement("span", "section-note", note));
    }
    section.append(heading);
    return section;
}

// 依比對狀態建立徽章，並提供無障礙標籤。
function createStatus(status) {
    const badge = createElement("span", `status-badge status-${status}`, statusLabels[status] || statusLabels.unknown);
    badge.setAttribute("aria-label", `比對狀態：${statusLabels[status] || statusLabels.unknown}`);
    return badge;
}

// 產生一列資料；標題列與一般資料列使用不同的無障礙角色。
function createDataRow(cells, values, isHeader = false) {
    const row = createElement("div", `data-row${isHeader ? " data-row-header" : ""}`);
    row.setAttribute("role", "row");
    cells.forEach((label, index) => {
        const cell = createElement("div", `data-cell${index === 0 && !isHeader ? " data-primary" : ""}`);
        cell.setAttribute("role", isHeader ? "columnheader" : "cell");
        if (!isHeader) {
            cell.dataset.label = label;
        }
        const value = values[index];
        if (value instanceof Node) {
            cell.append(value);
        } else {
            cell.textContent = value;
        }
        row.append(cell);
    });
    return row;
}

// 從靜態 JSON 讀取儀表板示範資料。
async function loadDashboardData() {
    const response = await fetch("./json/dashboard.json");
    if (!response.ok) {
        throw new Error("無法載入 Dashboard 示範資料。");
    }
    return response.json();
}

// 載入並組裝安全概況、漏洞比對結果及裝置紀錄。
export async function renderDashboard(container) {
    container.replaceChildren();
    try {
        const data = await loadDashboardData();
        const stack = createElement("div", "dashboard-stack");
        const summary = createSection("安全概況", `最近比對：${data.updatedAt}`);
        const summaryGrid = createElement("div", "summary-grid");

        data.summary.forEach((item) => {
            const card = createElement("article", "summary-card");
            const top = createElement("div", "summary-card-top");
            top.append(createElement("span", "summary-label", item.label));
            top.append(createElement("span", "summary-icon", item.icon));
            const value = createElement("div", `summary-value${item.isDate ? " is-date" : ""}`, String(item.value));
            if (item.unit) {
                value.append(createElement("span", "summary-unit", item.unit));
            }
            card.append(top, value);
            summaryGrid.append(card);
        });
        summary.append(summaryGrid);

        // 顯示最近的漏洞比對資料。
        const resultSection = createSection("最近漏洞比對結果", "共 4 筆示範紀錄");
        const resultPanel = createElement("div", "data-panel");
        const resultList = createElement("div", "data-list");
        resultList.setAttribute("role", "table");
        resultList.setAttribute("aria-label", "最近漏洞比對結果示範資料");
        resultList.append(createDataRow(["軟體名稱", "軟體版本", "CVE 編號", "比對狀態"], ["軟體名稱", "軟體版本", "CVE 編號", "比對狀態"], true));
        data.recentMatches.forEach((item) => {
            resultList.append(createDataRow(
                ["軟體名稱", "軟體版本", "CVE 編號", "比對狀態"],
                [item.softwareName, item.softwareVersion, item.cveId, createStatus(item.status)]
            ));
        });
        resultPanel.append(resultList);
        resultSection.append(resultPanel);

        // 顯示裝置清單，並為每筆紀錄標示最近比對狀態。
        const deviceSection = createSection("最近裝置紀錄", "裝置清單示範資料");
        const devicePanel = createElement("div", "data-panel");
        const deviceList = createElement("div", "data-list");
        deviceList.setAttribute("role", "table");
        deviceList.setAttribute("aria-label", "最近裝置紀錄示範資料");
        deviceList.append(createDataRow(["裝置名稱", "最後上傳時間", "最近比對狀態"], ["裝置名稱", "最後上傳時間", "最近比對狀態", ""], true));
        data.recentDevices.forEach((item) => {
            const row = createElement("div", "data-row device-row");
            row.setAttribute("role", "row");
            const name = createElement("div", "data-cell data-primary", item.deviceName);
            name.dataset.label = "裝置名稱";
            name.setAttribute("role", "cell");
            const uploaded = createElement("div", "data-cell", item.lastUpload);
            uploaded.dataset.label = "最後上傳時間";
            uploaded.setAttribute("role", "cell");
            const statusCell = createElement("div", "data-cell", undefined);
            statusCell.dataset.label = "最近比對狀態";
            statusCell.setAttribute("role", "cell");
            statusCell.append(createStatus(item.status));
            row.append(name, uploaded, statusCell);
            deviceList.append(row);
        });
        devicePanel.append(deviceList);
        deviceSection.append(devicePanel);

        const columns = createElement("div", "dashboard-columns");
        columns.append(resultSection, deviceSection);
        const notice = createElement("p", "security-note", "本系統主要使用 CISA KEV 已知遭利用漏洞資料進行比對。未發現符合條件的漏洞，不代表裝置完全安全。");
        stack.append(summary, columns, notice);
        container.append(stack);
    } catch (error) {
        // 載入失敗時同時顯示頁面提示與記錄錯誤，方便使用者及開發者辨識。
        const message = createElement("p", "connection-error", error.message);
        message.setAttribute("role", "alert");
        container.append(message);
        console.error("Dashboard load failed:", error);
    }
}