const sidebar = document.getElementById("sidebar");
const navigation = document.getElementById("sidebar-nav");
const menuToggle = document.getElementById("menu-toggle");
const backdrop = document.getElementById("sidebar-backdrop");
// 避免重複建立選單，或重複註冊共用的互動事件。
let initialized = false;
let interactionHandlersInitialized = false;

// 關閉側欄時一併同步按鈕狀態與遮罩。
function closeSidebar() {
    sidebar.classList.remove("is-open");
    menuToggle.setAttribute("aria-expanded", "false");
    menuToggle.setAttribute("aria-label", "開啟導覽選單");
    backdrop.hidden = true;
}

// 開啟側欄後將焦點移至第一個分類按鈕。
function openSidebar() {
    sidebar.classList.add("is-open");
    menuToggle.setAttribute("aria-expanded", "true");
    menuToggle.setAttribute("aria-label", "關閉導覽選單");
    backdrop.hidden = false;
    navigation.querySelector(".nav-item")?.focus();
}

// 全域側欄事件只註冊一次，避免重複初始化時觸發多次。
function bindInteractionHandlers() {
    if (interactionHandlersInitialized) {
        return;
    }

    menuToggle.addEventListener("click", () => {
        if (sidebar.classList.contains("is-open")) {
            closeSidebar();
        } else {
            openSidebar();
        }
    });
    backdrop.addEventListener("click", closeSidebar);
    document.addEventListener("keydown", (event) => {
        if (event.key === "Escape" && sidebar.classList.contains("is-open")) {
            closeSidebar();
            menuToggle.focus();
        }
    });
    window.matchMedia("(min-width: 1024px)").addEventListener("change", closeSidebar);
    interactionHandlersInitialized = true;
}

// 更新目前選取項目的無障礙狀態。
function setCurrentItem(button) {
    navigation.querySelectorAll(".nav-item").forEach((item) => {
        item.setAttribute("aria-current", item === button ? "page" : "false");
    });
}

// 使用 API 回傳的分類名稱與 CID 建立按鈕；名稱以 textContent 安全呈現。
function createClassButton(item, role, onNavigate) {
    const button = document.createElement("button");
    button.className = "nav-item";
    button.type = "button";
    button.dataset.cid = String(item.cid);
    button.setAttribute("aria-current", "false");

    const icon = document.createElement("span");
    icon.className = "nav-icon";
    icon.setAttribute("aria-hidden", "true");
    icon.textContent = role === "dashboard" ? "▦" : "▣";

    const title = document.createElement("span");
    title.className = "nav-title";
    title.textContent = item.child_name;

    button.append(icon, title);
    button.addEventListener("click", () => {
        // Device 的按鈕只負責展開子選單，載入事件另行處理。
        if (role === "device") {
            return;
        }
        setCurrentItem(button);
        onNavigate({
            id: role === "dashboard" ? "dashboard" : `class-${item.cid}`,
            title: item.child_name,
            cid: item.cid,
        });
        closeSidebar();
        if (!window.matchMedia("(min-width: 1024px)").matches) {
            document.getElementById("main-content").focus();
        }
    });
    return button;
}

function createSubmenuMessage(text, retry) {
    const message = document.createElement("div");
    message.className = "nav-submenu-message";
    message.setAttribute("role", "alert");

    const label = document.createElement("span");
    label.textContent = text;
    message.append(label);

    if (retry) {
        const retryButton = document.createElement("button");
        retryButton.className = "nav-retry-button";
        retryButton.type = "button";
        retryButton.textContent = "重試";
        retryButton.addEventListener("click", retry);
        message.append(retryButton);
    }

    return message;
}

// 取得指定父分類的子分類，並檢查 API 狀態與回傳資料格式。
async function loadSubclasses(parentCid, apiFetch, recoverInvalidAppToken) {
    const response = await apiFetch(`subclass/pcid/${parentCid}`);
    if (response.status === 401) {
        if (await recoverInvalidAppToken()) {
            return null;
        }
        throw new Error("登入憑證已失效，請重新登入後再試。");
    }
    if (!response.ok) {
        if (response.status === 403) {
            throw new Error("目前帳號沒有權限讀取此分類。");
        }
        if (response.status >= 500) {
            throw new Error("分類資料服務暫時無法使用，請稍後再試。");
        }
        throw new Error("無法載入分類資料，請稍後再試。");
    }

    const items = await response.json();
    if (!Array.isArray(items) || items.some((item) =>
        !item
        || !Number.isSafeInteger(item.cid)
        || item.cid <= 0
        || typeof item.child_name !== "string"
        || !Number.isSafeInteger(item.pcid)
        || item.pcid !== parentCid
    )) {
        throw new Error("分類資料格式不正確。");
    }
    return items;
}

// 分類在首次展開時才載入；成功結果快取，失敗時可由重試按鈕再次載入。
function createExpandableClass(
    item,
    apiFetch,
    recoverInvalidAppToken,
    onNavigate,
    deviceName = null,
    deviceCid = null,
) {
    const entry = document.createElement("div");
    entry.className = "nav-item-group";

    const button = document.createElement("button");
    button.className = "nav-item nav-item-child";
    button.type = "button";
    button.dataset.cid = String(item.cid);

    const icon = document.createElement("span");
    icon.className = "nav-icon";
    icon.setAttribute("aria-hidden", "true");
    icon.textContent = "▣";

    const title = document.createElement("span");
    title.className = "nav-title";
    title.textContent = item.child_name;

    const normalizedName = item.child_name.trim().toLowerCase();
    const leafTypes = new Set(["upload", "software", "result"]);
    const isLeaf = leafTypes.has(normalizedName);

    if (!isLeaf) {
        button.setAttribute("aria-expanded", "false");
        const indicator = document.createElement("span");
        indicator.className = "nav-expand-indicator";
        indicator.setAttribute("aria-hidden", "true");
        indicator.textContent = "›";
        button.append(icon, title, indicator);
    } else {
        button.append(icon, title);
        button.addEventListener("click", () => {
            setCurrentItem(button);
            onNavigate({
                id: `class-${item.cid}`,
                title: `${deviceName || ""} / ${item.child_name}`,
                cid: item.cid,
                deviceCid,
                deviceName,
                pageType: normalizedName,
                leafName: item.child_name,
            });
            closeSidebar();
            if (!window.matchMedia("(min-width: 1024px)").matches) {
                document.getElementById("main-content").focus();
            }
        });
        entry.append(button);
        return { entry, loadChildren: async () => {} };
    }

    const submenu = document.createElement("div");
    submenu.className = "nav-children";
    submenu.hidden = true;
    entry.append(button, submenu);

    let childrenLoaded = false;
    let childrenRequest = null;

    async function loadChildren(force = false) {
        if (childrenRequest) {
            await childrenRequest;
        }
        if (childrenLoaded && !force) {
            return;
        }

        childrenLoaded = false;
        childrenRequest = (async () => {
            const loading = document.createElement("div");
            loading.className = "nav-submenu-message";
            loading.textContent = "正在載入分類...";
            submenu.replaceChildren(loading);

            try {
                const children = await loadSubclasses(item.cid, apiFetch, recoverInvalidAppToken);
                if (children === null) {
                    return;
                }

                const childEntries = children.map((child) => createExpandableClass(
                    child,
                    apiFetch,
                    recoverInvalidAppToken,
                    onNavigate,
                    deviceName,
                    deviceCid,
                ).entry);
                if (childEntries.length === 0) {
                    const emptyMessage = document.createElement("div");
                    emptyMessage.className = "nav-submenu-message";
                    emptyMessage.textContent = "尚無子分類";
                    childEntries.push(emptyMessage);
                }
                submenu.replaceChildren(...childEntries);
                childrenLoaded = true;
            } catch (error) {
                submenu.replaceChildren(createSubmenuMessage(
                    error.message,
                    () => loadChildren(true),
                ));
                console.error(`Class ${item.cid} subclasses load failed:`, error);
            }
        })();

        try {
            await childrenRequest;
        } finally {
            childrenRequest = null;
        }
    }

    button.addEventListener("click", async () => {
        if (!submenu.hidden) {
            submenu.hidden = true;
            button.setAttribute("aria-expanded", "false");
            return;
        }

        submenu.hidden = false;
        button.setAttribute("aria-expanded", "true");
        await loadChildren();
    });

    return { entry, loadChildren };
}

function createAddDeviceDialog(apiFetch, recoverInvalidAppToken, refreshDevices) {
    const dialog = document.createElement("dialog");
    dialog.className = "device-dialog";

    const form = document.createElement("form");
    form.className = "device-dialog-form";

    const heading = document.createElement("h2");
    heading.textContent = "新增設備";

    const label = document.createElement("label");
    label.htmlFor = "new-device-name";
    label.textContent = "設備名稱";

    const input = document.createElement("input");
    input.id = "new-device-name";
    input.name = "name";
    input.type = "text";
    input.maxLength = 100;
    input.autocomplete = "off";
    input.required = true;

    const errorMessage = document.createElement("p");
    errorMessage.className = "device-dialog-error";
    errorMessage.setAttribute("role", "alert");

    const actions = document.createElement("div");
    actions.className = "device-dialog-actions";

    const cancelButton = document.createElement("button");
    cancelButton.className = "device-dialog-cancel";
    cancelButton.type = "button";
    cancelButton.textContent = "取消";
    cancelButton.addEventListener("click", () => dialog.close());

    const submitButton = document.createElement("button");
    submitButton.className = "device-dialog-submit";
    submitButton.type = "submit";
    submitButton.textContent = "新增設備";

    actions.append(cancelButton, submitButton);
    form.append(heading, label, input, errorMessage, actions);
    dialog.append(form);
    document.body.append(dialog);

    let submitting = false;
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        if (submitting) {
            return;
        }

        const name = input.value.trim();
        input.value = name;
        errorMessage.textContent = "";
        if (!name) {
            errorMessage.textContent = "請輸入設備名稱。";
            input.focus();
            return;
        }
        if (Array.from(name).length > 100) {
            errorMessage.textContent = "設備名稱不可超過 100 字元。";
            input.focus();
            return;
        }

        submitting = true;
        submitButton.disabled = true;
        try {
            const response = await apiFetch("devices", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ name }),
            });
            if (response.status === 401) {
                if (await recoverInvalidAppToken()) {
                    errorMessage.textContent = "登入憑證已失效，正在重新登入...";
                    return;
                }
                throw new Error("登入憑證已失效，請重新登入後再試。");
            }
            if (response.status === 409) {
                throw new Error("設備名稱已存在，請使用其他名稱。");
            }
            if (response.status === 403) {
                throw new Error("目前帳號沒有權限新增設備。");
            }
            if (response.status === 422) {
                throw new Error("設備名稱格式不正確，請確認名稱在 1 至 100 字元內。");
            }
            if (response.status === 500) {
                throw new Error("新增設備時發生伺服器錯誤，請稍後重試。");
            }
            if (response.status === 503) {
                throw new Error("設備服務暫時無法使用，請稍後重試。");
            }
            if (response.status !== 201) {
                throw new Error("新增設備失敗，請稍後重試。");
            }

            dialog.close();
            input.value = "";
            await refreshDevices();
        } catch (error) {
            errorMessage.textContent = error.message || "無法連線至設備服務，請稍後重試。";
            console.error("Device creation failed:", error);
        } finally {
            submitting = false;
            submitButton.disabled = false;
        }
    });

    return {
        open() {
            if (!dialog.open) {
                errorMessage.textContent = "";
                dialog.showModal();
                input.focus();
            }
        },
    };
}

function createDeviceMenu(item, apiFetch, recoverInvalidAppToken, onNavigate) {
    const entry = document.createElement("div");
    entry.className = "nav-item-group";

    const row = document.createElement("div");
    row.className = "nav-item-row";

    const button = document.createElement("button");
    button.className = "nav-item nav-item-expand";
    button.type = "button";
    button.dataset.cid = String(item.cid);
    button.setAttribute("aria-current", "false");
    button.setAttribute("aria-expanded", "false");

    const icon = document.createElement("span");
    icon.className = "nav-icon";
    icon.setAttribute("aria-hidden", "true");
    icon.textContent = "▣";

    const title = document.createElement("span");
    title.className = "nav-title";
    title.textContent = item.child_name;

    const indicator = document.createElement("span");
    indicator.className = "nav-expand-indicator";
    indicator.setAttribute("aria-hidden", "true");
    indicator.textContent = "›";
    button.append(icon, title, indicator);

    const submenu = document.createElement("div");
    submenu.className = "nav-children";
    submenu.hidden = true;
    entry.append(row, submenu);

    let childrenLoaded = false;
    let childrenRequest = null;

    async function loadChildren(force = false) {
        if (childrenRequest) {
            await childrenRequest;
        }
        if (childrenLoaded && !force) {
            return;
        }

        childrenLoaded = false;
        childrenRequest = (async () => {
            const loading = document.createElement("div");
            loading.className = "nav-submenu-message";
            loading.textContent = "正在載入分類...";
            submenu.replaceChildren(loading);
            try {
                const children = await loadSubclasses(item.cid, apiFetch, recoverInvalidAppToken);
                if (children === null) {
                    return;
                }
                const childEntries = children.map((child) =>
                    createExpandableClass(
                        child,
                        apiFetch,
                        recoverInvalidAppToken,
                        onNavigate,
                        child.child_name,
                        child.cid,
                    ).entry,
                );
                if (childEntries.length === 0) {
                    const emptyMessage = document.createElement("div");
                    emptyMessage.className = "nav-submenu-message";
                    emptyMessage.textContent = "尚無子分類";
                    childEntries.push(emptyMessage);
                }
                submenu.replaceChildren(...childEntries);
                childrenLoaded = true;
            } catch (error) {
                submenu.replaceChildren(createSubmenuMessage(
                    error.message,
                    () => loadChildren(true),
                ));
                console.error("Device subclasses load failed:", error);
            }
        })();

        try {
            await childrenRequest;
        } finally {
            childrenRequest = null;
        }
    }

    button.addEventListener("click", async () => {
        if (!submenu.hidden) {
            submenu.hidden = true;
            button.setAttribute("aria-expanded", "false");
            return;
        }

        submenu.hidden = false;
        button.setAttribute("aria-expanded", "true");
        await loadChildren();
    });

    const addButton = document.createElement("button");
    addButton.className = "nav-add-button";
    addButton.type = "button";
    addButton.textContent = "+";
    addButton.setAttribute("aria-label", "新增設備");
    addButton.title = "新增設備";

    const dialog = createAddDeviceDialog(apiFetch, recoverInvalidAppToken, () =>
        loadChildren(true),
    );
    addButton.addEventListener("click", () => dialog.open());

    row.append(button, addButton);
    return entry;
}

// 使用登入者的 personal_cid 載入頂層分類，再依名稱辨識 Dashboard 與 Device。
export async function initializeSidebar({ personalCid, apiFetch, recoverInvalidAppToken, onNavigate }) {
    if (initialized) {
        return;
    }

    const items = await loadSubclasses(personalCid, apiFetch, recoverInvalidAppToken);
    if (items === null) {
        return;
    }

    navigation.replaceChildren();
    items.forEach((item) => {
        const normalizedName = item.child_name.trim().toLowerCase();
        const role = normalizedName === "dashboard"
            ? "dashboard"
            : normalizedName === "device"
                ? "device"
                : "class";
        if (role === "device") {
            navigation.append(createDeviceMenu(item, apiFetch, recoverInvalidAppToken, onNavigate));
        } else {
            navigation.append(createClassButton(item, role, onNavigate));
        }
    });

    bindInteractionHandlers();
    initialized = true;

    const dashboard = items.find((item) => item.child_name.trim().toLowerCase() === "dashboard");
    if (dashboard) {
        onNavigate({ id: "dashboard", title: dashboard.child_name, cid: dashboard.cid });
        const dashboardButton = navigation.querySelector(`[data-cid="${dashboard.cid}"]`);
        if (dashboardButton) {
            setCurrentItem(dashboardButton);
        }
    }
}
