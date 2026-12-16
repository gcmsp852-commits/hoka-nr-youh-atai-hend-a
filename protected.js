// QTP1 第2領域用。第1領域の収容文字列と鍵は送信しない。
// wire: QTP1.mode.s|n.ephemeralPublic|salt|-.iv|-.data.signature|-
// QTP1 の方式・反復回数は固定。今後の変更は別バージョンで行う。
(() => {
  'use strict';
  const utf8 = new TextEncoder();
  const maxBody = 65536;
  const rounds = 600000;
  const keyVersion = 'QTP-KEY-1';
  const aes = {name:'AES-GCM', length:256};
  const agreement = {name:'ECDH', namedCurve:'P-384'};
  const pointLength = 97; // SEC 1 非圧縮形式 04 || X(48) || Y(48)
  const ec = {name:'ECDSA', namedCurve:'P-256'};
  const signing = {name:'ECDSA', hash:'SHA-256'};
  const env = globalThis.crypto || window.crypto;
  const subtle = env?.subtle;
  const serial = (...fields) => utf8.encode(JSON.stringify(fields));
  const random = size => env.getRandomValues(new Uint8Array(size));
  const gcm = (iv, additionalData) => ({name:'AES-GCM', iv, additionalData, tagLength:128});
  const keyError = '鍵ファイルの形式または種類が違います。';
  const dataError = '保護された本文の形式が正しくありません。';
  const signError = '署名を確認できません。発行元の検証用公開鍵とQRの組み合わせを確認してください。';

  function check(ok, message) {
    if (!ok) throw new Error(message);
  }

  function ready() {
    check(subtle && env?.getRandomValues, 'この環境では暗号機能を使えません。対応ブラウザでPC版またはHTTPSの読取画面を開いてください。');
  }

  function encode(bytes) {
    const data = new Uint8Array(bytes);
    let text = '';
    for (let i=0; i<data.length; i+=8192) text += String.fromCharCode(...data.subarray(i, i+8192));
    return btoa(text).replace(/=/g,'').replace(/\+/g,'-').replace(/\//g,'_');
  }

  // 余りビットを含めて表記を一意にする。非正規の表現や空白は認めない。
  function decode(text, length, message = dataError) {
    check(typeof text === 'string' && /^[a-zA-Z0-9_-]+$/.test(text) && text.length%4 !== 1, message);
    let raw;
    try { raw = atob(text.replace(/-/g,'+').replace(/_/g,'/') + '='.repeat((4-text.length%4)%4)); }
    catch { throw new Error(message); }
    const bytes = Uint8Array.from(raw, ch => ch.charCodeAt(0));
    check((!length || bytes.length === length) && encode(bytes) === text, message);
    return bytes;
  }

  const validText = s => typeof s === 'string' && s.length > 0 && s.length <= maxBody &&
    s.trim() && !/[\ud800-\udfff]/u.test(s);

  function checkFirst(first) {
    check(validText(first) && utf8.encode(first).length <= maxBody, '第1QRの収容データを確認できません。');
  }

  function checkMode(mode, signed) {
    check(typeof signed === 'boolean' && ['org','user','off'].includes(mode), '暗号化または署名の指定が正しくありません。');
    check(mode !== 'off' || signed, '暗号化と署名の両方が無効です。');
  }

  async function fromPassword(pass, salt, usage) {
    check(typeof pass === 'string' && pass.length <= 512 && pass.trim() === pass &&
      !/[\u0000-\u001f\u007f-\u009f\ud800-\udfff]/u.test(pass) &&
      Array.from(pass).length >= 12 && Array.from(pass).length <= 256,
      'パスワードは12〜256文字で、前後の空白と制御文字は使えません。');
    const bytes = utf8.encode(pass);
    try {
      const input = await subtle.importKey('raw', bytes, 'PBKDF2', false, ['deriveKey']);
      return await subtle.deriveKey({name:'PBKDF2', salt, iterations:rounds, hash:'SHA-256'}, input, aes, false, [usage]);
    } finally { bytes.fill(0); }
  }

  function purpose(role) {
    check(role === 'org' || role === 'sign', keyError);
    return role === 'sign'
      ? {algorithm:ec, pub:['verify'], priv:'sign'}
      : {algorithm:agreement, pub:[], priv:'deriveBits'};
  }

  function readFile(file, kind, role) {
    const need = role === 'org' ? '機関用' : '署名用';
    const name = role ? need + (kind === 'public' ? '公開鍵' : '秘密鍵') : '公開鍵';
    check(typeof file === 'string' && !!file && file.length <= 16384, name+'のJSONファイルを選択してください。');
    let data;
    try { data = JSON.parse(file); } catch { throw new Error(keyError); }
    check(data?.format === keyVersion && data.kind === kind && (!role || data.role === role),
      name+'のファイルを確認してください。');
    purpose(data.role);
    return data;
  }

  function privateParams(role, salt, iv, recipient) {
    const fields = [keyVersion, role, 'PBKDF2-SHA256', rounds, 'AES-256-GCM', encode(salt), encode(iv)];
    // 非抽出の機関秘密鍵は公開点を取り出せないため、対応する公開点を鍵ファイルに認証付きで併記。
    if (role === 'org') fields.push('ECDH-P384', recipient);
    return gcm(iv, serial(...fields));
  }

  async function generateKeys(role, pass) {
    ready();
    const spec = purpose(role);
    const salt = random(16), iv = random(12);
    const lock = await fromPassword(pass, salt, 'wrapKey');
    const pair = await subtle.generateKey(spec.algorithm, true, [...spec.pub, spec.priv]);
    const spki = await subtle.exportKey('spki', pair.publicKey);
    const recipient = role === 'org' ? encode(await subtle.exportKey('raw', pair.publicKey)) : undefined;
    const wrapped = await subtle.wrapKey('pkcs8', pair.privateKey, lock, privateParams(role, salt, iv, recipient));
    return {
      publicFile:JSON.stringify({format:keyVersion, role, kind:'public', spki:encode(spki)}),
      privateFile:JSON.stringify({format:keyVersion, role, kind:'private', kdf:'PBKDF2-SHA256',
        iterations:rounds, cipher:'AES-256-GCM', salt:encode(salt), iv:encode(iv), recipient, wrapped:encode(wrapped)})
    };
  }

  async function loadPublic(file, role) {
    const data = readFile(file, 'public', role);
    const spec = purpose(data.role);
    const spki = decode(data.spki, 0, keyError);
    try {
      return await subtle.importKey('spki', spki, spec.algorithm, true, spec.pub);
    } catch { throw new Error(keyError); }
  }

  async function fingerprint(file) {
    ready();
    const key = await loadPublic(file);
    const der = await subtle.exportKey('spki', key);
    const digest = new Uint8Array(await subtle.digest('SHA-256', der));
    return Array.from(digest, b => b.toString(16).padStart(2,'0').toUpperCase()).join(':');
  }

  async function loadPrivate(file, pass, role) {
    const data = readFile(file, 'private', role);
    check(data.kdf === 'PBKDF2-SHA256' && data.iterations === rounds && data.cipher === 'AES-256-GCM', keyError);
    const spec = purpose(role);
    const salt = decode(data.salt, 16, keyError), iv = decode(data.iv, 12, keyError);
    const wrapped = decode(data.wrapped, 0, keyError);
    if (role === 'org') check(decode(data.recipient, pointLength, keyError)[0] === 4, keyError);
    const lock = await fromPassword(pass, salt, 'unwrapKey');
    try {
      const key = await subtle.unwrapKey('pkcs8', wrapped, lock, privateParams(role, salt, iv, data.recipient),
        spec.algorithm, false, [spec.priv]);
      return {key, recipient:data.recipient};
    } catch {
      throw new Error((role === 'org' ? '機関用' : '署名用')+'秘密鍵を開けません。鍵ファイルとパスワードを確認してください。');
    }
  }

  // 送信側は毎回新規の一時鍵を使う。HKDFのinfoは暗号用途と送受双方の公開点を順序付きで束縛。
  // 公開点の検証・鍵共有・鍵導出はWeb Cryptoに委ねる。生の共有値は暗号鍵として使わない。
  async function deriveContentKey(own, peer, ephemeral, recipient, iv, usage) {
    const shared = new Uint8Array(await subtle.deriveBits({name:'ECDH', public:peer}, own, 384));
    try {
      check(shared.length === 48 && shared.some(b => b !== 0), keyError);
      const input = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
      const info = serial('QTP1/org/ECDH-P384/HKDF-SHA256/AES-256-GCM', ephemeral, recipient);
      return await subtle.deriveKey({name:'HKDF', hash:'SHA-256', salt:iv, info}, input, aes, false, [usage]);
    } finally { shared.fill(0); }
  }

  const tagOf = async body => encode(new Uint8Array(await subtle.digest('SHA-256', utf8.encode(body))).subarray(0,16));
  const signatureInput = (first, unsigned) => serial('QTP1/signature', first, unsigned);
  const dataParams = (first, header, iv) => gcm(iv, serial('QTP1/body', first, header));

  async function seal({first, text, mode, signed = true, signFile, signPass, orgFile, password}) {
    ready();
    checkFirst(first);
    checkMode(mode, signed);
    check(validText(text), '第2QRの本文が空欄、長すぎるか、無効な文字が含まれています。');
    const bytes = utf8.encode(text);
    // 署名は Web Crypto の ECDSA P-256 (r||s) 64バイト。AESの認証タグは16バイト。
    const prefix = ['QTP1',mode,signed?'s':'n'];
    const paramLength = mode === 'org' ? Math.ceil(pointLength*4/3) : mode === 'user' ? 22 : 1;
    const overhead = prefix.join('.').length + 4 + paramLength + (mode === 'off' ? 1 : 16) + (signed ? 86 : 1);
    const max = Math.floor((maxBody-overhead)*3/4) - (mode === 'off' ? 0 : 16);
    check(bytes.length <= max, 'この設定での第2QRの本文はUTF-8で'+max+'バイトまでです。');
    let param = '-', iv = null, key;
    if (mode === 'org') {
      const recipient = await loadPublic(orgFile, 'org');
      const recipientPoint = encode(await subtle.exportKey('raw', recipient));
      const pair = await subtle.generateKey(agreement, false, ['deriveBits']);
      param = encode(await subtle.exportKey('raw', pair.publicKey));
      iv = random(12);
      key = await deriveContentKey(pair.privateKey, recipient, param, recipientPoint, iv, 'encrypt');
    } else if (mode === 'user') {
      const salt = random(16);
      param = encode(salt);
      key = await fromPassword(password, salt, 'encrypt');
      iv = random(12);
    }
    const header = [...prefix, param, iv ? encode(iv) : '-'].join('.');
    const payload = mode === 'off' ? bytes : await subtle.encrypt(dataParams(first, header, iv), key, bytes);
    const unsigned = header+'.'+encode(payload);
    let signature = '-';
    if (signed) {
      const {key:issuer} = await loadPrivate(signFile, signPass, 'sign');
      signature = encode(await subtle.sign(signing, issuer, signatureInput(first, unsigned)));
    }
    const body = unsigned+'.'+signature;
    check(body.length <= maxBody, '登録できる本文のサイズを超えています。');
    return {body, tag:await tagOf(body)};
  }

  // 署名なしの場合は、ここではQRとの対応と形式だけを確認する。
  // 第1領域との対応と暗号文の完全性は open のAES-GCM検証で確認する。
  async function authenticate({body, tag, first, verifyFile, signed = true}) {
    ready();
    checkFirst(first);
    check(typeof body === 'string' && body.length <= maxBody && body.startsWith('QTP1.'), dataError);
    check(typeof tag === 'string' && tag.length === 22 && tag === await tagOf(body),
      '保存本文とQRの確認値が一致しません。');
    const fields = body.split('.');
    check(fields.length === 7, dataError);
    const [,mode,flag,param,nonce,data,signature] = fields;
    checkMode(mode, signed);
    check(flag === (signed ? 's' : 'n') && (signed ? signature !== '-' : signature === '-'),
      'QRと保存本文の署名設定が一致しません。');
    const header = fields.slice(0,5).join('.');
    const payload = decode(data);
    let iv, extra;
    if (mode === 'off') {
      check(param === '-' && nonce === '-', dataError);
    } else {
      check(payload.length > 16, dataError);
      iv = decode(nonce, 12);
      extra = decode(param, mode === 'org' ? pointLength : 16);
    }
    if (signed) {
      const sig = decode(signature, 64, signError);
      const trusted = await loadPublic(verifyFile, 'sign');
      const ok = await subtle.verify(signing, trusted, sig, signatureInput(first, header+'.'+data));
      check(ok, signError);
    }
    return {mode, signed, header, payload, iv, extra};
  }

  async function verify(options) {
    const {mode, signed} = await authenticate(options);
    return {mode, signed};
  }

  async function open({body, tag, first, verifyFile, signed = true, orgFile, orgPass, password}) {
    const {mode, header, payload, iv, extra} = await authenticate({body, tag, first, verifyFile, signed});
    let clear = payload;
    if (mode !== 'off') {
      const org = mode === 'org';
      const own = org ? await loadPrivate(orgFile, orgPass, 'org') : null;
      let contentKey = org ? null : await fromPassword(password, extra, 'decrypt');
      try {
        if (org) {
          check(extra[0] === 4, dataError);
          const sender = await subtle.importKey('raw', extra, agreement, false, []);
          contentKey = await deriveContentKey(own.key, sender, encode(extra), own.recipient, iv, 'decrypt');
        }
        clear = new Uint8Array(await subtle.decrypt(dataParams(first, header, iv), contentKey, payload));
      } catch {
        throw new Error('本文を復号できません。'+(org?'機関用の鍵':'本文のパスワード')+'と第1QRを確認してください。');
      }
    }
    try { return new TextDecoder('utf-8', {fatal:true, ignoreBOM:true}).decode(clear); }
    catch { throw new Error(dataError); }
    finally { clear.fill(0); }
  }

  // サーバー保管用の独立した暗号文。鍵は暗号化する第2領域だけに含める。
  // QTV1.base64url(IV 12バイト || 暗号文 || GCMタグ16バイト)
  const vault = 'QTV1';
  const vaultLimit = Math.floor((maxBody - vault.length - 1) * 3/4) - 12 - 16;

  async function storePrivate(text) {
    ready();
    check(validText(text), '保存する本文が空欄、長すぎるか、無効な文字が含まれています。');
    const bytes = utf8.encode(text);
    check(bytes.length <= vaultLimit, '暗号化して保存する本文はUTF-8で'+vaultLimit+'バイトまでです。');
    const secret = random(32), iv = random(12);
    try {
      const key = await subtle.importKey('raw', secret, aes, false, ['encrypt']);
      const encrypted = await subtle.encrypt(gcm(iv, utf8.encode(vault)), key, bytes);
      const packed = new Uint8Array(iv.length + encrypted.byteLength);
      packed.set(iv);
      packed.set(new Uint8Array(encrypted), iv.length);
      return {body:vault+'.'+encode(packed), key:encode(secret)};
    } finally {
      secret.fill(0);
      bytes.fill(0);
    }
  }

  async function readPrivate(body, key) {
    ready();
    check(typeof body === 'string' && body.length <= maxBody && body.startsWith(vault+'.'), dataError);
    const packed = decode(body.slice(vault.length+1));
    check(packed.length > 28, dataError);
    const keyError = '保存本文の復号鍵が正しくありません。';
    check(typeof key === 'string' && key.length === 43, keyError);
    const secret = decode(key, 32, keyError);
    let bytes;
    try {
      const contentKey = await subtle.importKey('raw', secret, aes, false, ['decrypt']);
      const params = gcm(packed.subarray(0,12), utf8.encode(vault));
      bytes = new Uint8Array(await subtle.decrypt(params, contentKey, packed.subarray(12)));
      return new TextDecoder('utf-8', {fatal:true, ignoreBOM:true}).decode(bytes);
    } catch {
      throw new Error('暗号化された保存本文を復号できません。本文と鍵の組み合わせを確認してください。');
    } finally {
      secret.fill(0);
      bytes?.fill(0);
    }
  }

  window.QTProtected = Object.freeze({generateKeys, fingerprint, seal, verify, open, storePrivate, readPrivate});
})();
