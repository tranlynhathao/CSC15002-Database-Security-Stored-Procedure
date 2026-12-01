// Client-side encryption for salaries and grades (RSA-OAEP 2048, SHA-256).
//
// Key custody
//   * Each employee generates their own key pair in their own browser. Only the public key is
//     registered with the server, which signs the registration.
//   * The private key is kept in IndexedDB as a NON-EXTRACTABLE CryptoKey: script running in the
//     page can ask the browser to decrypt with it, but cannot read the key material. The PEM
//     backup is offered exactly once, at generation time, as a file download.
//   * Data is only ever encrypted to a public key whose registration the server verified
//     (integrity === "VERIFIED"); a key substituted in the database is refused.
const DbsecCrypto = (() => {
  const OAEP = { name: "RSA-OAEP", hash: "SHA-256" };
  const DB_NAME = "dbsec-keys";
  const STORE = "privateKeys";
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  function subtle() {
    if (!globalThis.crypto?.subtle) throw new Error("Web Crypto is not available in this browser.");
    return globalThis.crypto.subtle;
  }

  function toBase64(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    return btoa(binary);
  }

  function fromBase64(base64) {
    const clean = String(base64 || "").replace(/\s+/g, "");
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(clean)) throw new Error("Invalid base64 data.");
    const binary = atob(clean);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
    return bytes.buffer;
  }

  // Accepts PEM with LF/CRLF, surrounding whitespace or a UTF-8 BOM; rejects other labels.
  function pemToDer(pem, label) {
    const text = String(pem || "").replace(/^﻿/, "").trim();
    if (/-----BEGIN ENCRYPTED PRIVATE KEY-----/.test(text)) { // gitleaks:allow (pattern used to reject encrypted PEM input, not a key)
      throw new Error("Encrypted private key files are not supported. Import the PEM downloaded when the key was generated.");
    }
    const match = text.match(/^-----BEGIN ([A-Z ]+)-----([\s\S]+?)-----END ([A-Z ]+)-----$/);
    if (!match || match[1] !== label || match[3] !== label) throw new Error(`This is not a ${label} file.`);
    return fromBase64(match[2]);
  }

  function publicPemFromSpki(spki) {
    return `-----BEGIN PUBLIC KEY-----${toBase64(spki)}-----END PUBLIC KEY-----`;
  }

  function privatePemFromPkcs8(pkcs8) {
    const body = toBase64(pkcs8).match(/.{1,64}/g).join("\n");
    return `-----BEGIN PRIVATE KEY-----\n${body}\n-----END PRIVATE KEY-----\n`;
  }

  async function fingerprint(publicPem) {
    const digest = await subtle().digest("SHA-256", pemToDer(publicPem, "PUBLIC KEY"));
    return toBase64(digest).slice(0, 22);
  }

  // ---------- IndexedDB vault ----------
  function openVault() {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(DB_NAME, 1);
      request.onupgradeneeded = () => request.result.createObjectStore(STORE);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  }

  async function vault(mode, action) {
    const db = await openVault();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, mode);
        const result = action(tx.objectStore(STORE));
        tx.oncomplete = () => resolve(result?.result);
        tx.onerror = () => reject(tx.error);
      });
    } finally {
      db.close();
    }
  }

  const vaultKey = (manv) => String(manv || "").toUpperCase();

  async function putRecord(manv, privateKey, publicPem) {
    if (privateKey.extractable) throw new Error("Refusing to store an extractable private key.");
    const fp = await fingerprint(publicPem); // computed before the transaction opens
    await vault("readwrite", (store) => store.put({ privateKey, fingerprint: fp }, vaultKey(manv)));
  }

  async function getRecord(manv) {
    return vault("readonly", (store) => store.get(vaultKey(manv)));
  }

  // ---------- public API ----------

  /** Generates a key pair, keeps a non-extractable private key and returns the backup PEM once. */
  async function generateKeyPair(manv) {
    const pair = await subtle().generateKey(
      { ...OAEP, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) },
      true,
      ["encrypt", "decrypt"],
    );
    const publicPem = publicPemFromSpki(await subtle().exportKey("spki", pair.publicKey));
    const pkcs8 = await subtle().exportKey("pkcs8", pair.privateKey);
    const stored = await subtle().importKey("pkcs8", pkcs8, OAEP, false, ["decrypt"]);
    await putRecord(manv, stored, publicPem);
    return { publicPem, backupPem: privatePemFromPkcs8(pkcs8) };
  }

  /** Imports a backup PEM after checking it matches the employee's registered public key. */
  async function importPrivateKey(manv, privatePem, registeredPublicPem) {
    const key = await subtle().importKey("pkcs8", pemToDer(privatePem, "PRIVATE KEY"), OAEP, false, ["decrypt"]);
    const probe = crypto.getRandomValues(new Uint8Array(16));
    const publicKey = await subtle().importKey("spki", pemToDer(registeredPublicPem, "PUBLIC KEY"), OAEP, false, ["encrypt"]);
    try {
      const roundTrip = new Uint8Array(await subtle().decrypt(OAEP, key, await subtle().encrypt(OAEP, publicKey, probe)));
      if (roundTrip.length !== probe.length || !roundTrip.every((b, i) => b === probe[i])) throw new Error();
    } catch {
      throw new Error("The selected private key does not match your registered public key.");
    }
    await putRecord(manv, key, registeredPublicPem);
  }

  async function hasKeyFor(manv, publicPem) {
    if (!publicPem) return false;
    const record = await getRecord(manv);
    return Boolean(record && record.fingerprint === (await fingerprint(publicPem)));
  }

  async function forgetKey(manv) {
    await vault("readwrite", (store) => store.delete(vaultKey(manv)));
  }

  async function forgetAll() {
    await vault("readwrite", (store) => store.clear());
  }

  /** Encrypts only to a server-verified public key. */
  async function encryptFor(signedPublicKey, plaintext) {
    if (!signedPublicKey?.value || signedPublicKey.integrity !== "VERIFIED") {
      throw new Error("The encryption key is missing or failed server verification. Data was not encrypted.");
    }
    const key = await subtle().importKey("spki", pemToDer(signedPublicKey.value, "PUBLIC KEY"), OAEP, false, ["encrypt"]);
    return toBase64(await subtle().encrypt(OAEP, key, encoder.encode(String(plaintext))));
  }

  /** Returns the plaintext, or null when this browser holds no matching private key. */
  async function decryptFor(manv, publicPem, ciphertextBase64) {
    if (!ciphertextBase64 || !(await hasKeyFor(manv, publicPem))) return null;
    const record = await getRecord(manv);
    const plain = await subtle().decrypt(OAEP, record.privateKey, fromBase64(ciphertextBase64));
    return decoder.decode(plain);
  }

  function downloadBackup(manv, privatePem) {
    const blob = new Blob([privatePem], { type: "application/x-pem-file" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `${vaultKey(manv)}_private_key.pem`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return { generateKeyPair, importPrivateKey, hasKeyFor, forgetKey, forgetAll, encryptFor, decryptFor, downloadBackup };
})();

globalThis.DbsecCrypto = DbsecCrypto;
