import { apiFetch, initializeLiff, recoverInvalidAppToken } from "./liff.js";
import { initializeSidebar } from "./sidebar.js";
import { renderDashboard } from "./dashboard.js";
import { renderSoftware } from "./software.js";
import { renderResult } from "./result.js";
import { renderUpload } from "./upload.js";

const pageTitle = document.getElementById("page-title");
const pageContent = document.getElementById("page-content");
const notificationButton = document.getElementById("notification-button");
let pageRequestId = 0;

// 依導覽項目顯示對應頁面；尚未完成的功能先呈現提示訊息。
async function renderPage(item) {
    const requestId = ++pageRequestId;
    // Dashboard 使用獨立 API，其餘動態分類依頁面類型載入。
    pageTitle.textContent = item.id === "dashboard" ? "安全總覽" : item.title;
    if (item.id === "dashboard") {
        await renderDashboard(
            pageContent,
            apiFetch,
            recoverInvalidAppToken,
            () => requestId === pageRequestId,
        );
        return;
    }
    if (item.pageType === "software") {
        await renderSoftware(
            pageContent,
            item,
            apiFetch,
            recoverInvalidAppToken,
            () => requestId === pageRequestId,
        );
        return;
    }
    if (item.pageType === "result") {
        await renderResult(
            pageContent,
            item,
            apiFetch,
            recoverInvalidAppToken,
            () => requestId === pageRequestId,
        );
        return;
    }
    if (item.pageType === "upload") {
        await renderUpload(
            pageContent,
            item,
            apiFetch,
            recoverInvalidAppToken,
            () => requestId === pageRequestId,
        );
        return;
    }

    const page = document.createElement("section");
    page.className = "placeholder-page";
    const message = document.createElement("p");
    if (item.pageType && item.deviceName) {
        message.textContent = `目前 ${item.deviceName} 的 ${item.leafName || item.pageType} 頁面尚未實作。`;
    } else {
        message.textContent = "功能開發中。此頁面目前尚未提供實際資料或操作。";
    }
    page.append(message);
    pageContent.replaceChildren(page);
}

// 啟動 LIFF，並載入導覽選單與初始頁面。
async function startApp() {
    // 先完成登入並由 /api/auth/me 取得 personal_cid，再載入私人分類。
    const session = await initializeLiff();
    if (!session) {
        return;
    }

    try {
        // 將登入取得的 CID 與 JWT API 請求函式交給動態側欄。
        await initializeSidebar({
            personalCid: session.personalCid,
            apiFetch,
            recoverInvalidAppToken,
            onNavigate: renderPage,
        });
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