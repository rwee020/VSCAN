import { initializeLiff } from "./liff.js";
import { initializeSidebar } from "./sidebar.js";
import { renderDashboard } from "./dashboard.js";

const pageTitle = document.getElementById("page-title");
const pageContent = document.getElementById("page-content");
const notificationButton = document.getElementById("notification-button");

// 依導覽項目顯示對應頁面；尚未完成的功能先呈現提示訊息。
function renderPage(item) {
    pageTitle.textContent = item.title;
    if (item.id === "dashboard") {
        renderDashboard(pageContent);
        return;
    }

    const page = document.createElement("section");
    page.className = "placeholder-page";
    const message = document.createElement("p");
    message.textContent = "功能開發中。此頁面目前尚未提供實際資料或操作。";
    page.append(message);
    pageContent.replaceChildren(page);
}

// 啟動 LIFF，並載入導覽選單與初始頁面。
async function startApp() {
    initializeLiff();
    try {
        await initializeSidebar(renderPage);
    } catch (error) {
        pageContent.textContent = error.message;
        console.error("Sidebar initialization failed:", error);
    }
}

// 通知按鈕會切換至導覽中的通知頁。
notificationButton.addEventListener("click", () => {
    document.querySelector('[data-page="notifications"]')?.click();
});

startApp();