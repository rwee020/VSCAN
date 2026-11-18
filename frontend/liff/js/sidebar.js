const sidebar = document.getElementById("sidebar");
const navigation = document.getElementById("sidebar-nav");
const menuToggle = document.getElementById("menu-toggle");
const backdrop = document.getElementById("sidebar-backdrop");

// 關閉側邊選單並同步更新按鈕狀態與背景遮罩。
function closeSidebar() {
    sidebar.classList.remove("is-open");
    menuToggle.setAttribute("aria-expanded", "false");
    menuToggle.setAttribute("aria-label", "開啟導覽選單");
    backdrop.hidden = true;
}

// 開啟側邊選單後，將焦點移至第一個導覽項目。
function openSidebar() {
    sidebar.classList.add("is-open");
    menuToggle.setAttribute("aria-expanded", "true");
    menuToggle.setAttribute("aria-label", "關閉導覽選單");
    backdrop.hidden = false;
    const firstItem = navigation.querySelector(".nav-item");
    firstItem?.focus();
}

// 載入導覽資料、建立按鈕，並註冊選單互動事件。
export async function initializeSidebar(onNavigate) {
    const response = await fetch("./json/sidebar.json");
    if (!response.ok) {
        throw new Error("無法載入導覽選單。");
    }

    const items = await response.json();
    navigation.replaceChildren();

    // 每筆設定建立一個導覽按鈕，點擊時更新選取狀態並切換頁面。
    items.forEach((item) => {
        const button = document.createElement("button");
        button.className = "nav-item";
        button.type = "button";
        button.dataset.page = item.id;
        button.setAttribute("aria-current", item.id === "dashboard" ? "page" : "false");

        const icon = document.createElement("span");
        icon.className = "nav-icon";
        icon.setAttribute("aria-hidden", "true");
        icon.textContent = item.icon;

        const title = document.createElement("span");
        title.className = "nav-title";
        title.textContent = item.title;

        button.append(icon, title);
        button.addEventListener("click", () => {
            navigation.querySelectorAll(".nav-item").forEach((navItem) => {
                navItem.setAttribute("aria-current", navItem === button ? "page" : "false");
            });
            onNavigate(item);
            closeSidebar();
            if (!window.matchMedia("(min-width: 1024px)").matches) {
                document.getElementById("main-content").focus();
            }
        });
        navigation.append(button);
    });

    // 若清單含有儀表板，將它設為預設顯示頁面。
    const dashboard = items.find((item) => item.id === "dashboard");
    if (dashboard) {
        onNavigate(dashboard);
    }

    // 設定選單開關、背景點擊、Escape 鍵及螢幕尺寸變更行為。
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
}