/* QRの識別・署名・複写判定が終わってから、表示する文字列だけを復元する。 */
(() => {
  "use strict";

  const origin = "https://qrtwin.jp";
  const pagesOrigin = "https://gcmsp852-commits.github.io";
  const dataPattern = /^#Q3\/([A-Za-z0-9]{6}(?:[A-Za-z0-9]{2})?)$/;
  const linkPattern = /^https:\/\/qrtwin\.jp\/([ud])\/([A-Za-z0-9]{6}(?:[A-Za-z0-9]{2})?)$/i;
  const resultField = /^(?:resText[12]|dsResContent|colorRes[1-4]|newColorRes(?:[1-6]|Combined))$/;
  const protectedPrefix = /^QTP1\.(org|user|off)\.(s|n)\./;
  const firstField = /^(resText|colorRes|newColorRes)1$/;
  const secondField = /^(resText|colorRes|newColorRes)(?:2|Combined)$/;
  const requests = new Map();
  let scan = null;
  let protection = null;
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
    protection?.dispose();
    scan = null;
  }

  // 画面を離れるときは復号結果と秘密の入力を消し、遅れて返った結果も破棄する。
  // 鍵のファイル選択中にも OS がページを一時的に非表示にすることがある。
  window.addEventListener?.("pagehide", reset);
  document.addEventListener?.("visibilitychange", () => {
    if (document.hidden) protection?.lock();
  });
  document.addEventListener?.("freeze", () => protection?.lock());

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

  function showDataControl(element, path, session = null) {
    const onPages = location.origin === pagesOrigin;
    const vault = !!session?.key;
    const button = document.createElement("button");
    button.type = "button";
    button.className = "qt-short-load";
    button.textContent = vault ? message("保護された本文を表示", "Show protected text")
      : message("保存された本文を表示", "Show stored text");
    const output = document.createElement("div");
    output.className = "qt-short-output";
    output.setAttribute("role", "status");
    output.setAttribute("data-no-i18n", "");
    element.append(button, output);
    button.addEventListener("click", async () => {
      if (button.disabled || session?.closed || (vault && !session.key)) return;
      button.disabled = true;
      const controller = new AbortController();
      requests.set(element, controller);
      const timer = setTimeout(() => controller.abort(), 15000);
      output.textContent = message("取得中…", "Loading…");
      try {
        // Pages からはID以外の読取結果や認証情報を送らない。限定本文は別タブで開く。
        const response = await fetch(onPages || vault ? origin + path : path, {
          headers: { Accept: "text/plain" },
          credentials: onPages || vault ? "omit" : "same-origin",
          referrerPolicy: "no-referrer",
          cache: "no-store",
          redirect: "error",
          signal: controller.signal
        });
        if (requests.get(element) !== controller) return;
        if (!response.ok) {
          if (vault) throw new Error("unavailable");
          showError(output, response.status, path, onPages);
          if (onPages && (response.status === 401 || response.status === 403)) button.remove();
          return;
        }
        if (!/^text\/plain(?:\s*;|$)/i.test(response.headers.get("Content-Type") || "")) {
          if (vault) throw new Error("type");
          showError(output, 0, path, onPages);
          return;
        }
        const body = await response.text();
        if (requests.get(element) !== controller) return;
        if (vault) {
          if (!body.startsWith("QTV1.") || body.length > 65536) throw new Error("packet");
          const text = await window.QTProtected.readPrivate(body, session.key);
          if (requests.get(element) !== controller || session.closed || document.hidden) return;
          if (typeof text !== "string" || !text.length) throw new Error("empty");
          session.key = null;
          output.textContent = text;
          button.remove();
          return;
        }
        if (/^QT[PV]1\./.test(body)) {
          output.textContent = message("保護されたデータです。元のQRツインを読み直してください。", "Protected data. Scan the original QR Twin again.");
          button.remove();
          return;
        }
        // 保存した HTML や別の短縮符号も本文のまま表示する。
        output.textContent = body;
        button.remove();
      } catch {
        if (requests.get(element) === controller) {
          if (vault) output.textContent = message("保護本文を開けません。通信状態、データ、利用期限を確認してください。",
            "Cannot open protected text. Check the network, data and expiry.");
          else showError(output, 0, path, onPages);
        }
      } finally {
        clearTimeout(timer);
        if (requests.get(element) === controller) requests.delete(element);
        button.disabled = false;
        button.textContent = message("もう一度取得", "Retry");
      }
    });
  }

  async function keyText(input) {
    const file = input.files[0];
    if (!file?.size || file.size > 16384) throw new Error("key");
    return file.text();
  }

  async function packetTag(body) {
    const bytes = new TextEncoder().encode(body);
    const hash = await crypto.subtle.digest("SHA-256", bytes);
    return btoa(String.fromCharCode(...new Uint8Array(hash, 0, 16)))
      .replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
  }

  function showProtected(element, first, body, signed) {
    const panel = document.createElement("section");
    panel.className = "qt-protected";
    panel.setAttribute("data-no-i18n", "");
    panel.setAttribute("translate", "no");
    const add = (parent, type, cls, ja, en) => {
      const child = document.createElement(type);
      child.className = cls;
      if (ja) child.textContent = message(ja, en);
      parent.append(child);
      return child;
    };
    const field = (parent, cls, type, ja, en) => {
      const label = add(parent, "label", "qt-protected-field", ja, en);
      const input = add(label, "input", cls);
      input.type = type;
      input.autocomplete = "off";
      if (type === "file") input.accept = ".json,application/json";
      return input;
    };
    const action = (parent, cls, ja, en) => {
      const button = add(parent, "button", cls, ja, en);
      button.type = "button";
      return button;
    };
    const signature = add(panel, "strong", "qt-protected-signature");
    const status = add(panel, "p", "qt-protected-status");
    status.setAttribute("role", "status");
    const check = add(panel, "div", "qt-protected-check");
    let key = null;
    if (signed) {
      add(check, "p", "qt-protected-help",
        "信頼できる発行元から別途受け取った署名検証用の公開鍵を選択してください。",
        "Choose the verification key obtained separately from a trusted issuer.");
      key = field(check, "qt-verify-file", "file", "署名検証用の公開鍵（JSON）", "Verification public key (JSON)");
    }
    const verify = signed
      ? action(check, "qt-verify", "電子署名を確認", "Verify signature")
      : action(check, "qt-verify", "暗号化データを確認", "Check encrypted data");
    const fingerprint = add(panel, "div", "qt-protected-fingerprint");
    const unlock = add(panel, "div", "qt-protected-unlock");
    const org = add(unlock, "div", "qt-org-fields");
    const orgFile = field(org, "qt-org-file", "file", "機関の復号用秘密鍵（JSON）", "Organization private key (JSON)");
    const orgPass = field(org, "qt-org-pass", "password", "秘密鍵のパスワード", "Private key password");
    const userPass = field(unlock, "qt-user-pass", "password", "本文の復号パスワード", "Decryption password");
    const open = action(unlock, "qt-open", "復号して表示", "Decrypt and display");
    const output = add(panel, "div", "qt-protected-output");
    output.setAttribute("translate", "no");
    const close = action(panel, "qt-protected-close", "保護データを消去", "Clear protected data");
    add(panel, "p", "qt-protected-help",
      "鍵とパスワードは端末内で使います。閲覧者が公的機関の職員かどうかは確認しません。",
      "Keys and passwords stay on this device. The reader does not check the viewer’s institutional affiliation.");
    element.replaceChildren(panel);

    let packet = null, pending = null, session = null;
    const operation = { element, lock, dispose };
    protection = operation;
    const current = task => protection === operation && pending === task && !document.hidden && panel.isConnected;
    const showStatus = (ja, en, error = false) => {
      status.textContent = message(ja, en);
      status.dataset.error = String(error);
    };
    const initial = () => {
      signature.dataset.verified = "false";
      signature.textContent = signed ? message("電子署名未確認", "Signature not verified")
        : message("電子署名なし（発行元は未確認）", "Unsigned. Issuer not verified.");
    };
    function clearSecrets() {
      cancel(output);
      if (session) {
        session.closed = true;
        session.key = null;
        session = null;
      }
      userPass.value = orgPass.value = orgFile.value = "";
      output.textContent = "";
    }
    function busy(value) {
      open.disabled = verify.disabled = orgFile.disabled = orgPass.disabled = userPass.disabled = value;
      if (key) key.disabled = value;
    }
    function lock() {
      pending?.abort();
      pending = null;
      clearSecrets();
      busy(false);
      // ファイル選択のため一時的に隠れた場合も、暗号文と公開鍵だけで再試行できる。
      if (packet) {
        showStatus("秘密鍵または復号パスワードを入力してください。", "Enter your key or decryption password.");
        return;
      }
      if (key) key.value = "";
      fingerprint.textContent = "";
      unlock.hidden = true;
      check.hidden = false;
      status.textContent = "";
      initial();
    }
    function dispose() {
      packet = null;
      lock();
      protection = null;
      if (element.contains(panel)) element.textContent = message("消去しました。再度読み取ってください。", "Cleared. Scan again.");
    }
    function display(text, mode) {
      if (typeof text !== "string" || !text.slice(3)) throw new Error("empty");
      clearSecrets();
      const value = text.slice(3);
      if (text.startsWith("V1:")) {
        if (mode === "off") throw new Error("mode");
        const pair = JSON.parse(value);
        if (!Array.isArray(pair) || pair.length !== 2 || typeof pair[0] !== "string" ||
            typeof pair[1] !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(pair[1])) throw new Error("format");
        const match = /^(?:https:\/\/qrtwin\.jp\/d\/|#Q3\/)([A-Za-z0-9]{6})$/.exec(pair[0]);
        if (!match) throw new Error("ref");
        session = {key:pair[1]};
        showDataControl(output, "/d/" + match[1], session);
      } else if (text.startsWith("T1:") && !/^(?:https:\/\/qrtwin\.jp\/[ud]\/|#Q3\/)[A-Za-z0-9]{6}$/.test(value)) {
        output.textContent = value;
      } else if (text.startsWith("D1:")) {
        output.textContent = window.QTShortCodec.decode(value);
      } else if (text.startsWith("R1:") || text.startsWith("T1:")) {
        // 許可された参照だけに操作を出す。復号や署名確認で自動通信は行わない。
        const compact = dataPattern.exec(value);
        const link = linkPattern.exec(value);
        const kind = compact ? "d" : link?.[1].toLowerCase();
        if (!kind) throw new Error("link");
        const path = "/" + kind + "/" + (compact ? compact[1] : link[2]);
        if (kind === "d" && [pagesOrigin, origin].includes(location.origin)) {
          output.textContent = origin + path;
          session = {};
          showDataControl(output, path, session);
        } else {
          addLink(output, origin + path, origin + path);
        }
      } else throw new Error("format");
      packet = null;
      if (key) key.value = "";
      unlock.hidden = true;
    }
    close.addEventListener("click", () => {
      if (protection === operation) dispose();
    });
    verify.addEventListener("click", async () => {
      if (pending || protection !== operation || check.hidden || document.hidden) return;
      if (signed && !key.files.length) {
        showStatus("署名検証用の公開鍵ファイルを選択してください。", "Choose the verification public key file.", true);
        return;
      }
      const task = pending = new AbortController();
      busy(true);
      initial();
      fingerprint.textContent = "";
      let step = "key";
      try {
        const verifyFile = signed ? await keyText(key) : "";
        const fp = signed ? await window.QTProtected.fingerprint(verifyFile) : "";
        if (!current(task)) return;
        if (signed) fingerprint.textContent = message("公開鍵の識別値 ", "Key fingerprint ") + fp;
        step = "verify";
        showStatus("保護データを確認中…", "Checking protected data…");
        const tag = await packetTag(body);
        if (!current(task)) return;
        const args = {body, tag, first, verifyFile, signed};
        const result = await window.QTProtected.verify(args);
        if (!current(task)) return;
        if (result.signed !== signed || !["off", "user", "org"].includes(result.mode) ||
            (result.mode === "off" && !signed)) throw new Error("mode");
        if (result.mode === "off") {
          const text = await window.QTProtected.open(args);
          if (!current(task)) return;
          display(text, result.mode);
          showStatus("署名付き本文です。暗号化されていません。", "Signed text. Not encrypted.");
        } else {
          packet = {...args, mode: result.mode};
          org.hidden = result.mode !== "org";
          userPass.parentElement.hidden = result.mode !== "user";
          unlock.hidden = false;
          showStatus(result.mode === "org" ? "機関の秘密鍵で復号できます。" : "本文のパスワードを入力してください。",
            result.mode === "org" ? "Use the organization's private key." : "Enter the text decryption password.");
        }
        if (signed) {
          signature.textContent = message("電子署名検証済み（選択した公開鍵）", "Signature verified with the selected key");
          signature.dataset.verified = "true";
        }
        check.hidden = true;
      } catch {
        if (!current(task)) return;
        if (step === "key") {
          showStatus("署名検証用の公開鍵ファイルを確認してください。", "Check the verification public key file.", true);
        } else {
          if (signed) signature.textContent = message("電子署名を確認できません", "Signature could not be verified");
          showStatus("第1QRと第2QRの組み合わせ、鍵、またはデータに問題があります。本文は表示しません。",
            "Check the QR pair, key and data. Text has been withheld.", true);
        }
      } finally {
        if (pending === task) { pending = null; busy(false); }
      }
    });
    open.addEventListener("click", async () => {
      if (pending || protection !== operation || !packet || document.hidden) return;
      const usingKey = packet.mode === "org";
      if (usingKey ? (!orgFile.files.length || !orgPass.value) : !userPass.value) {
        showStatus(usingKey ? "機関の秘密鍵とパスワードを指定してください。" : "復号パスワードを入力してください。",
          usingKey ? "Select the private key and enter its password." : "Enter the decryption password.", true);
        return;
      }
      const task = pending = new AbortController();
      busy(true);
      showStatus("復号中…", "Decrypting…");
      try {
        const keyTextOrEmpty = usingKey ? await keyText(orgFile) : "";
        if (!current(task)) return;
        const result = window.QTProtected.open({
          ...packet, orgFile: keyTextOrEmpty, orgPass: orgPass.value, password: userPass.value
        });
        clearSecrets();
        const text = await result;
        if (!current(task)) return;
        display(text, packet.mode);
        if (session?.key) {
          showStatus("本文の取得準備ができました。閲覧後は消去してください。",
            "Ready to retrieve the text. Clear after viewing.");
        } else {
          showStatus("復号しました。閲覧後は消去してください。", "Decrypted. Clear after viewing.");
        }
      } catch {
        if (!current(task)) return;
        clearSecrets();
        showStatus("復号できません。鍵とパスワード、データを確認してください。", "Check the key, password and data.", true);
      } finally {
        if (pending === task) { pending = null; busy(false); }
      }
    });
    lock();
  }

  function render(element, raw, allowed) {
    if (!resultField.test(element.id)) return false;
    cancel(element);
    const first = firstField.exec(element.id);
    if (first || protection?.element === element) protection?.dispose();
    if (first) scan = allowed && typeof raw === "string" && raw && !raw.startsWith("QTP1.")
      ? { family: first[1], text: raw } : null;
    if (!raw || typeof raw !== "string") return false;
    if (raw.startsWith("QTP1.")) {
      const format = protectedPrefix.exec(raw);
      const second = secondField.exec(element.id);
      if (!format || !allowed || !second || scan?.family !== second[1] || !window.QTProtected ||
          !window.crypto?.subtle || raw.length > 65536) {
        element.textContent = message("保護データを確認できません。元のQRツインを読み直してください。",
          "Protected data unavailable. Scan the original QR Twin again.");
      } else {
        protection?.dispose();
        showProtected(element, scan.text, raw, format[2] === "s");
      }
      return true;
    }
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
