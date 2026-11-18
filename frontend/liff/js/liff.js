const status = document.getElementById("status");
const username = document.getElementById("username");
const profileImage = document.getElementById("profile-image");
const profileFallback = document.getElementById("profile-fallback");
const connectionError = document.getElementById("connection-error");
const apiBaseUrl = new URL("../api/", window.location.href);
let appAccessToken = null;

function apiUrl(path) {
    return new URL(path.replace(/^\/+/, ""), apiBaseUrl);
}

export async function apiFetch(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (appAccessToken) {
        headers.set("Authorization", `Bearer ${appAccessToken}`);
    }
    return fetch(apiUrl(path), { ...options, headers });
}

// 取得 LIFF 設定、完成 SDK 初始化，並更新登入者資訊。
export async function initializeLiff() {
    try {
        // SDK、伺服器設定與 LIFF ID 都必須就緒才能繼續初始化。
        if (typeof liff === "undefined") {
            throw new Error("LIFF SDK 載入失敗，請重新整理頁面。");
        }

        const configResponse = await fetch("./config");
        if (!configResponse.ok) {
            throw new Error("無法取得 LIFF 設定，請稍後再試。");
        }

        const config = await configResponse.json();
        if (!config.liffId) {
            throw new Error("LIFF ID 尚未設定。");
        }

        await liff.init({ liffId: config.liffId });

        // 尚未登入時導向 LINE 登入；登入後以 ID Token 向後端驗證身分。
        if (!liff.isLoggedIn()) {
            status.textContent = "正在前往 LINE 登入...";
            liff.login();
            return;
        }

        const idToken = liff.getIDToken();
        if (!idToken) {
            throw new Error("無法取得 LINE 登入憑證，請重新登入。");
        }

        status.textContent = "正在驗證 VSCAN 帳號...";
        const loginResponse = await fetch(apiUrl("auth/line"), {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ id_token: idToken }),
        });
        if (!loginResponse.ok) {
            throw new Error("VSCAN 登入驗證失敗，請稍後再試。");
        }

        const login = await loginResponse.json();
        appAccessToken = login.access_token;
        const userResponse = await apiFetch("auth/me");
        if (!userResponse.ok) {
            appAccessToken = null;
            throw new Error("無法載入 VSCAN 使用者資料，請重新登入。");
        }

        const user = await userResponse.json();
        username.textContent = user.display_name || "LINE 使用者";
        status.textContent = "LINE 登入成功";

        if (user.picture_url) {
            profileImage.src = user.picture_url;
            profileImage.hidden = false;
            profileFallback.hidden = true;
        }
    } catch (error) {
        // 初始化任一步驟失敗時，更新畫面狀態並記錄錯誤。
        status.textContent = "LINE 連線失敗";
        connectionError.textContent = `LIFF 初始化失敗：${error.message}`;
        connectionError.hidden = false;
    }
}