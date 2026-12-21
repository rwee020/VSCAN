export function createElement(tagName, className, text) {
    const element = document.createElement(tagName);
    if (className) {
        element.className = className;
    }
    if (text !== undefined) {
        element.textContent = text;
    }
    return element;
}

export function displayValue(value) {
    if (typeof value !== "string" || !value.trim()) {
        return "—";
    }
    return value.trim();
}

function parseSoftwareItems(items) {
    if (!Array.isArray(items)) {
        throw new Error("Software 資料格式不正確。");
    }

    return items.map((item) => {
        if (
            !item
            || typeof item !== "object"
            || Array.isArray(item)
            || (item.name !== null && typeof item.name !== "string")
        ) {
            throw new Error("Software 資料格式不正確。");
        }

        const entityData = item.entity_data;
        if (
            entityData !== null
            && (
                !entityData
                || typeof entityData !== "object"
                || Array.isArray(entityData)
            )
        ) {
            throw new Error("Software 資料格式不正確。");
        }

        const publisher = entityData?.publisher;
        const version = entityData?.version;
        if (
            (publisher !== undefined && publisher !== null && typeof publisher !== "string")
            || (version !== undefined && version !== null && typeof version !== "string")
        ) {
            throw new Error("Software 資料格式不正確。");
        }

        return {
            name: displayValue(item.name),
            publisher: displayValue(publisher),
            version: displayValue(version),
        };
    });
}

function createStateRow(text, className = "") {
    const row = createElement("tr", "software-state-row");
    const cell = createElement("td", className, text);
    cell.colSpan = 3;
    row.append(cell);
    return row;
}

function createSoftwarePage(rows) {
    const page = createElement("section", "software-page");
    const toolbar = createElement("div", "software-toolbar");
    const heading = createElement("div", "software-heading");
    heading.append(createElement("h2", "", "軟體清單"));
    const count = createElement("span", "software-count", `共 ${rows.length} 筆`);
    heading.append(count);

    const searchLabel = createElement("label", "software-search");
    const searchText = createElement("span", "visually-hidden", "搜尋軟體");
    const searchInput = createElement("input", "", undefined);
    searchInput.type = "search";
    searchInput.placeholder = "搜尋名稱、發行商或版本";
    searchInput.autocomplete = "off";
    searchLabel.append(searchText, searchInput);
    toolbar.append(heading, searchLabel);

    const scroll = createElement("div", "software-table-scroll");
    scroll.tabIndex = 0;
    scroll.setAttribute("role", "region");
    scroll.setAttribute("aria-label", "軟體清單表格");

    const table = createElement("table", "software-table");
    table.setAttribute("aria-label", "軟體清單");
    const tableHead = createElement("thead");
    const headerRow = createElement("tr");
    ["軟體名稱", "發行商", "版本"].forEach((label) => {
        headerRow.append(createElement("th", "", label));
    });
    tableHead.append(headerRow);
    const tableBody = createElement("tbody");
    table.append(tableHead, tableBody);
    scroll.append(table);
    page.append(toolbar, scroll);

    function renderRows(filteredRows) {
        const bodyRows = filteredRows.map((row) => {
            const tableRow = createElement("tr");
            [row.name, row.publisher, row.version].forEach((value) => {
                tableRow.append(createElement("td", "", value));
            });
            return tableRow;
        });
        if (bodyRows.length === 0) {
            bodyRows.push(createStateRow("沒有符合搜尋條件的軟體。", "software-empty"));
        }
        tableBody.replaceChildren(...bodyRows);
    }

    if (rows.length === 0) {
        tableBody.append(createStateRow("尚未上傳軟體清單。", "software-empty"));
    } else {
        renderRows(rows);
    }

    searchInput.addEventListener("input", () => {
        const query = searchInput.value.trim().toLocaleLowerCase();
        const filteredRows = query
            ? rows.filter((row) =>
                [row.name, row.publisher, row.version].some((value) =>
                    value.toLocaleLowerCase().includes(query),
                ),
            )
            : rows;
        renderRows(filteredRows);
    });

    return page;
}

function renderState(container, text, className) {
    const state = createElement("div", `software-state ${className}`, text);
    state.setAttribute("role", "alert");
    container.replaceChildren(state);
}

async function loadSoftware(cid, apiFetch, recoverInvalidAppToken, isCurrent) {
    let response;
    try {
        response = await apiFetch(`co/${cid}`);
    } catch {
        throw new Error("無法連線至 Software 資料服務，請稍後再試。");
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
        throw new Error("目前帳號沒有權限讀取此 Software 清單。");
    }
    if (response.status === 503) {
        throw new Error("Software 資料服務暫時無法使用，請稍後再試。");
    }
    if (response.status >= 500) {
        throw new Error("Software 資料服務暫時無法使用，請稍後再試。");
    }
    if (!response.ok) {
        throw new Error("無法載入 Software 清單，請稍後再試。");
    }

    let items;
    try {
        items = await response.json();
    } catch {
        throw new Error("Software 資料格式不正確。");
    }
    return parseSoftwareItems(items);
}

export async function renderSoftware(
    container,
    item,
    apiFetch,
    recoverInvalidAppToken,
    isCurrent = () => true,
) {
    renderState(container, "正在載入 Software 清單...", "software-loading");

    if (!Number.isSafeInteger(item?.cid) || item.cid <= 0) {
        renderState(container, "Software 分類資料不正確。", "software-error");
        return;
    }

    try {
        const rows = await loadSoftware(
            item.cid,
            apiFetch,
            recoverInvalidAppToken,
            isCurrent,
        );
        if (!isCurrent() || rows === null) {
            return;
        }
        container.replaceChildren(createSoftwarePage(rows));
    } catch (error) {
        if (!isCurrent()) {
            return;
        }
        renderState(container, error.message, "software-error");
        console.error("Software load failed:", error);
    }
}
