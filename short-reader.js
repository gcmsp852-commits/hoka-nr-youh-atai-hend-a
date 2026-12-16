/* QRの識別・署名・複写判定が終わってから、表示する文字列だけを復元する。 */
(() => {
  "use strict";

  const origin = "https://qrtwin.jp";
  const pagesOrigin = "https://gcmsp852-commits.github.io";
  const dataPattern = /^#Q3\/([A-Za-z0-9]{6}(?:[A-Za-z0-9]{2})?)$/;
  const linkPattern = /^https:\/\/qrtwin\.jp\/([ud])\/([A-Za-z0-9]{6}(?:[A-Za-z0-9]{2})?)$/i;
  const resultField = /^(?:resText[12]|dsResContent|colorRes[1-4]|newColorRes(?:[1-6]|Combined))$/;
  const requests = new Map();
  const message = (ja, en) => document.documentElement.lang.startsWith("ja") ? ja : en;

  function cancel(element) {
    const controller = requests.get(element);
    if (controller) {
      requests.delete(element);
      controller.abort();
    }
  }

  function reset() {
    for (const element of requests.keys()) cancel(element);
  }

  window.addEventListener?.("pagehide", reset);

  function addLink(element, url, label) {
    const link = document.createElement("a");
    link.href = url;
    link.textContent = label;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    element.append(link);
  }

  function showError(output, status, path, onPages) {
    if (onPages && (status === 401 || status === 403)) {
      output.textContent = message(
        "限定公開です。発行者本人または管理者としてログインし、この画面に戻って「本文を直接開く」を押してください。",
        "This text is private. Sign in as its issuer or an administrator, then return here and open the text directly."
      );
      addLink(output, origin + "/short/admin/", message("ログイン", "Sign in"));
      addLink(output, origin + path, message("本文を直接開く", "Open text directly"));
      return;
    }
    switch (status) {
      case 401:
        output.textContent = message("発行者としてログイン後、もう一度お試しください。", "Sign in as the issuer, then retry. ");
        addLink(output, "/short/admin/", message("ログイン", "Sign in"));
        break;
      case 403:
        output.textContent = message("このデータを閲覧する権限がありません。", "You do not have permission to view this data.");
        break;
      case 404:
        output.textContent = message("データが登録されていません。", "No data is registered for this code.");
        break;
      case 410:
        output.textContent = message("公開が停止されたか、期限が切れています。", "The link has been disabled or expired.");
        break;
      default:
        output.textContent = message("本文を取得できませんでした。通信状態を確認してください。", "Could not load the text. Check your connection.");
        addLink(output, origin + path, message("本文を直接開く", "Open text directly"));
    }
  }

  function showDataControl(element, path) {
    const onPages = location.origin === pagesOrigin;
    const button = document.createElement("button");
    button.type = "button";
    button.className = "qt-short-load";
    button.textContent = message("保存された本文を表示", "Show stored text");
    const output = document.createElement("div");
    output.className = "qt-short-output";
    output.setAttribute("role", "status");
    output.setAttribute("data-no-i18n", "");
    element.append(button, output);
    button.addEventListener("click", async () => {
      if (button.disabled) return;
      button.disabled = true;
      const controller = new AbortController();
      requests.set(element, controller);
      const timer = setTimeout(() => controller.abort(), 15000);
      output.textContent = message("取得中…", "Loading…");
      try {
        // Pages からはID以外の読取結果や認証情報を送らない。限定本文は別タブで開く。
        const response = await fetch(onPages ? origin + path : path, {
          headers: { Accept: "text/plain" },
          credentials: onPages ? "omit" : "same-origin",
          referrerPolicy: "no-referrer",
          cache: "no-store",
          redirect: "error",
          signal: controller.signal
        });
        if (requests.get(element) !== controller) return;
        if (!response.ok) {
          showError(output, response.status, path, onPages);
          if (onPages && (response.status === 401 || response.status === 403)) button.remove();
          return;
        }
        if (!/^text\/plain(?:\s*;|$)/i.test(response.headers.get("Content-Type") || "")) {
          showError(output, 0, path, onPages);
          return;
        }
        const body = await response.text();
        if (requests.get(element) !== controller) return;
        // 保存した HTML や別の短縮符号も本文のまま表示する。
        output.textContent = body;
        button.remove();
      } catch {
        if (requests.get(element) === controller) showError(output, 0, path, onPages);
      } finally {
        clearTimeout(timer);
        if (requests.get(element) === controller) requests.delete(element);
        button.disabled = false;
        button.textContent = message("もう一度取得", "Retry");
      }
    });
  }

  function render(element, raw, allowed) {
    if (!resultField.test(element.id)) return false;
    cancel(element);
    if (!raw || typeof raw !== "string") return false;
    const code = dataPattern.exec(raw);
    const text = code ? origin + "/d/" + code[1] : (window.QTShortCodec?.decode(raw) ?? raw);
    const shortLink = linkPattern.exec(text);
    if (text === raw && !shortLink) return false;
    // 制限時・認証失敗時は専用コードを展開せず、サーバーへの導線を表示しない。
    if (!allowed) {
      element.textContent = raw;
      return true;
    }
    element.replaceChildren();
    if (shortLink && shortLink[1] === "d" && (location.origin === pagesOrigin || location.origin === origin)) {
      element.textContent = text;
      showDataControl(element, "/d/" + shortLink[2]);
    } else if (/^https?:\/\/[^\s]+$/i.test(text)) {
      addLink(element, text, text);
    } else {
      const restored = document.createElement("span");
      restored.style.whiteSpace = "pre-wrap";
      restored.textContent = text;
      element.append(restored);
    }
    return true;
  }

  window.QTShortReader = Object.freeze({ render, reset });
})();
