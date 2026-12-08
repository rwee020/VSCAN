const status = document.getElementById("status");
const username = document.getElementById("username");
const profileImage = document.getElementById("profile-image");
const profileFallback = document.getElementById("profile-fallback");
const connectionError = document.getElementById("connection-error");
// API 位址以目前 LIFF 頁面位置為基準，支援部署在不同路徑下。
const apiBaseUrl = new URL("../api/", window.location.href);
// 分別限制 LINE 登入恢復與 VSCAN JWT 恢復，避免無效憑證造成重導循環。
const loginRecoveryKey = "vscan.liff.loginRecoveryAttempted";
const apiJwtRecoveryKey = "vscan.liff.apiJwtRecoveryAttempted";
let appAccessToken = null;

function apiUrl(path) {
    // 移除開頭斜線，讓 API 路徑維持在 apiBaseUrl 下。
    return new URL(path.replace(/^\/+/, ""), apiBaseUrl);
}

// 顯示登入錯誤，並提供由使用者明確操作的重新登入按鈕。
function showLoginFailure(message) {
    status.textContent = "LINE 登入失敗";
    connectionError.textContent = `${message} `;
    const retryButton = document.createElement("button");
    retryButton.type = "button";
    retryButton.textContent = "重新登入";
    retryButton.addEventListener("click", () => {
        try {
            sessionStorage.removeItem(loginRecoveryKey);
            if (liff.isLoggedIn()) {
                liff.logout();
            }
            if (liff.isInClient()) {
                window.location.reload();
                return;
            }
            liff.login();
        } catch {
            showLoginFailure("無法啟動 LINE 登入，請重新整理頁面或於 LINE 中重新開啟。");
        }
    });
    connectionError.append(retryButton);
    connectionError.hidden = false;
}

// 確認 LIFF ID Token 存在且尚未過期，再交由後端驗證。
function getValidLineIdToken() {
    try {
        const decoded = liff.getDecodedIDToken();
        const exp = decoded && typeof decoded === "object" && !Array.isArray(decoded)
            ? decoded.exp
            : null;
        if (typeof exp !== "number" || !Number.isFinite(exp) || exp <= Math.floor(Date.now() / 1000)) {
            return null;
        }

        const idToken = liff.getIDToken();
        return typeof idToken === "string" && idToken.trim() ? idToken : null;
    } catch {
        return null;
    }
}

// 無法讀取 sessionStorage 時採保守策略，避免無法記錄恢復次數而無限重試。
function hasAttemptedLoginRecovery() {
    try {
        return sessionStorage.getItem(loginRecoveryKey) === "1";
    } catch {
        return true;
    }
}

// 只自動嘗試一次 LINE 登入恢復；再次失敗時改由使用者手動重試。
async function recoverLineLogin() {
    if (hasAttemptedLoginRecovery()) {
        showLoginFailure("自動重新登入後仍無法驗證 LINE 帳號，請手動重新登入。");
        return;
    }

    try {
        sessionStorage.setItem(loginRecoveryKey, "1");
    } catch {
        showLoginFailure("瀏覽器無法安全記錄重新登入狀態，請手動重新登入。");
        return;
    }

    status.textContent = "LINE 登入憑證已失效，正在重新登入...";
    try {
        if (liff.isLoggedIn()) {
            liff.logout();
        }

        if (liff.isInClient()) {
            // LIFF browser performs login during init; liff.login() isn't supported there.
            window.location.reload();
            return;
        }

        liff.login();
    } catch {
        showLoginFailure("無法自動重新登入 LINE，請手動重新登入。");
    }
}

// VSCAN JWT 失效時沿用 LINE 登入恢復流程，並以獨立旗標限制重試次數。
export async function recoverInvalidAppToken() {
    try {
        if (
            sessionStorage.getItem(apiJwtRecoveryKey) === "1"
            || hasAttemptedLoginRecovery()
        ) {
            return false;
        }
        sessionStorage.setItem(apiJwtRecoveryKey, "1");
    } catch {
        return false;
    }

    await recoverLineLogin();
    return true;
}

// 將目前的 VSCAN JWT 附加至 API 請求；成功讀取分類 API 後清除 JWT 恢復旗標。
export async function apiFetch(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (appAccessToken) {
        headers.set("Authorization", `Bearer ${appAccessToken}`);
    }
    const response = await fetch(apiUrl(path), { ...options, headers });
    if (response.ok && /^subclass\/pcid\/\d+$/.test(path.replace(/^\/+/, ""))) {
        try {
            sessionStorage.removeItem(apiJwtRecoveryKey);
        } catch {
            // Successful authenticated API access should not depend on session storage.
        }
    }
    return response;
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
            if (hasAttemptedLoginRecovery()) {
                showLoginFailure("自動重新登入後仍未完成 LINE 登入，請手動重新登入。");
                return;
            }

            if (liff.isInClient()) {
                await recoverLineLogin();
                return;
            }

            status.textContent = "正在前往 LINE 登入...";
            liff.login();
            return;
        }

        const idToken = getValidLineIdToken();
        if (!idToken) {
            await recoverLineLogin();
            return;
        }

        status.textContent = "正在驗證 VSCAN 帳號...";
        const loginResponse = await fetch(apiUrl("auth/line"), {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ id_token: idToken }),
        });
        if (loginResponse.status === 401) {
            let detail = null;
            try {
                detail = (await loginResponse.clone().json()).detail;
            } catch {
                // A non-JSON 401 is not treated as an expired LINE ID token.
            }
            if (detail === "Invalid or expired LINE ID token") {
                await recoverLineLogin();
                return;
            }
        }
        if (!loginResponse.ok) {
            throw new Error("VSCAN 登入驗證失敗，請稍後再試。");
        }

        const login = await loginResponse.json();
        appAccessToken = login.access_token;
        const userResponse = await apiFetch("auth/me");
        if (userResponse.status === 401) {
            const recoveryStarted = await recoverInvalidAppToken();
            if (!recoveryStarted) {
                connectionError.textContent = "VSCAN 登入憑證持續失效，請稍後重試或手動重新登入。";
                connectionError.hidden = false;
            }
            return null;
        }
        if (!userResponse.ok) {
            throw new Error("無法載入 VSCAN 使用者資料，請稍後重試。");
        }

        const user = await userResponse.json();
        // personal_cid 必須是有效正整數，避免錯誤地請求公開根分類 CID 0。
        if (!Number.isSafeInteger(user.personal_cid) || user.personal_cid <= 0) {
            throw new Error("無法取得 VSCAN 個人分類資料。");
        }
        try {
            sessionStorage.removeItem(loginRecoveryKey);
        } catch {
            // A successful sign-in should still proceed if session storage is unavailable.
        }
        username.textContent = user.display_name || "LINE 使用者";
        status.textContent = "LINE 登入成功";
        connectionError.hidden = true;

        if (user.picture_url) {
            profileImage.src = user.picture_url;
            profileImage.hidden = false;
            profileFallback.hidden = true;
        }
        return { personalCid: user.personal_cid };
    } catch {
        showLoginFailure("LIFF 初始化或 VSCAN 驗證失敗，請稍後重試。");
        return null;
    }
}