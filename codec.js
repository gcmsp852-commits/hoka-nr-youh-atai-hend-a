/* 置換辞書 v1。発行済みの QR を復元できるよう、変更時は新しい版を追加する。 */
(() => {
  "use strict";

  const prefix = "#Q1/";
  const dedicated = /^#Q3\/[A-Za-z0-9]{6}(?:[A-Za-z0-9]{2})?$/;
  const entries = [
    ["~1", "https://www."], ["~2", "https://"], ["~3", "http://"],
    ["~4", ".co.jp/"], ["~5", ".com/"], ["~6", ".ne.jp/"],
    ["~7", ".or.jp/"], ["~8", ".jp/"], ["~9", ".html"], ["~0", ".php"],
    ["~a", '<a href="'], ["~b", "</a>"], ["~c", '">'],
    ["~d", 'target="_blank"'], ["~e", 'rel="noopener noreferrer"'],
    ["~f", '<img src="'], ["~g", 'alt="'], ["~h", '<div class="'],
    ["~i", "</div>"], ["~j", '<span class="'], ["~k", "</span>"], ["~l", "<br>"],
    ["~m", "index"], ["~n", "?utm_source="], ["~o", "&utm_medium="],
    ["~p", "&utm_campaign="], ["~q", "?id="], ["~r", "&id="],
    ["~s", "page="], ["~t", "detail"], ["~u", "category"], ["~v", "item"],
    ["&01", "https://tcodes.jp/"], ["&02", "https://taketomo.co.jp/"],
    ["&03", "https://www.secomtrust.net/"], ["&04", "https://www.denso-wave.com/"],
    ["&05", "https://www.denso.com/"], ["&06", "https://www.kddi.com/"],
    ["&07", "https://www.tohohd.co.jp/"], ["&08", "https://www.takarapac.com/"],
    ["&09", "https://www.marukin-print.co.jp/"], ["&10", "https://www.secom.co.jp/"],
    ["&11", "https://www.holdings.toppan.com/"],
    ["~~", "~"], ["&&", "&"]
  ];
  const originals = new Map(entries);
  const tokens = new Map(entries.map(([token, text]) => [text, token]));
  // 会社の URL や &utm_medium= を、その一部分や記号のエスケープより先に処理する。
  const pattern = [...tokens.keys()].sort((a, b) => b.length - a.length)
    .map(text => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|");
  const matches = new RegExp(pattern, "g");
  const utf8 = new TextEncoder();

  // 既存の文章や壊れたデータとの取り違えを抑えるため、原文の CRC-16/CCITT-FALSE を添える。
  function checksum(text) {
    let crc = 0xffff;
    for (const byte of utf8.encode(text)) {
      crc ^= byte << 8;
      for (let bit = 0; bit < 8; bit++) {
        crc = ((crc << 1) ^ ((crc & 0x8000) ? 0x1021 : 0)) & 0xffff;
      }
    }
    return crc.toString(16).toUpperCase().padStart(4, "0");
  }

  function encode(text) {
    const body = text.replace(matches, part => tokens.get(part));
    // 辞書の原文と符号はすべて ASCII なので、UTF-8 の削減バイト数は文字数の差と等しい。
    // 予約済みの形式と等しい原文だけは、通常の文章として戻せるよう必ず包む。
    if (body.length + prefix.length + 4 >= text.length && !text.startsWith(prefix) && !dedicated.test(text)) return text;
    return prefix + checksum(text) + body;
  }

  function decode(text) {
    if (!text.startsWith(prefix)) return text;
    const start = prefix.length + 4;
    const expected = text.slice(prefix.length, start);
    if (!/^[0-9A-F]{4}$/.test(expected) || text.length <= start) return text;
    let result = "";
    for (let i = start; i < text.length;) {
      const symbol = text[i];
      if (symbol !== "~" && symbol !== "&") {
        result += symbol;
        i++;
        continue;
      }
      const length = symbol === "&" && text[i + 1] !== "&" ? 3 : 2;
      const value = originals.get(text.slice(i, i + length));
      if (value === undefined) return text;
      result += value;
      i += length;
    }
    return checksum(result) === expected && encode(result) === text ? result : text;
  }

  window.QTShortCodec = Object.freeze({ encode, decode });
})();
