const CryptoLab4 = (() => {
  const KEY_PREFIX = "LAB4_PRIVATE_KEY::";
  const textEncoder = new TextEncoder();
  const textDecoder = new TextDecoder();

  function ensureSubtle() {
    if (!globalThis.crypto || !globalThis.crypto.subtle) {
      throw new Error("Web Crypto is not available in this browser.");
    }
    return globalThis.crypto.subtle;
  }

  function stringToUtf16LeBuffer(value) {
    const input = String(value || "");
    const bytes = new Uint8Array(input.length * 2);
    for (let i = 0; i < input.length; i += 1) {
      const code = input.charCodeAt(i);
      bytes[i * 2] = code & 0xff;
      bytes[i * 2 + 1] = code >> 8;
    }
    return bytes.buffer;
  }

  function arrayBufferToBase64(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    const chunkSize = 0x8000;
    for (let i = 0; i < bytes.length; i += chunkSize) {
      binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
    }
    return btoa(binary);
  }

  function base64ToArrayBuffer(base64) {
    const normalized = String(base64 || "").trim();
    if (!normalized) {
      return new ArrayBuffer(0);
    }

    const binary = atob(normalized);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  }

  function normalizePem(pem) {
    return String(pem || "").replace(/\r/g, "").trim();
  }

  function pemBodyToArrayBuffer(pem) {
    const body = normalizePem(pem)
      .replace(/-----BEGIN [^-]+-----/g, "")
      .replace(/-----END [^-]+-----/g, "")
      .replace(/\s+/g, "");
    return base64ToArrayBuffer(body);
  }

  function formatPem(label, base64Body, multiline = true) {
    if (!multiline) {
      return `-----BEGIN ${label}-----${base64Body}-----END ${label}-----`;
    }

    const wrapped = base64Body.match(/.{1,64}/g)?.join("\n") || base64Body;
    return `-----BEGIN ${label}-----\n${wrapped}\n-----END ${label}-----`;
  }

  async function sha1Hex(value) {
    const subtle = ensureSubtle();
    const digest = await subtle.digest("SHA-1", stringToUtf16LeBuffer(value));
    return Array.from(new Uint8Array(digest))
      .map((byte) => byte.toString(16).padStart(2, "0"))
      .join("");
  }

  async function generateEmployeeKeyMaterial() {
    const subtle = ensureSubtle();
    const keyPair = await subtle.generateKey(
      {
        name: "RSA-OAEP",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["encrypt", "decrypt"],
    );

    const publicKey = await subtle.exportKey("spki", keyPair.publicKey);
    const privateKey = await subtle.exportKey("pkcs8", keyPair.privateKey);

    return {
      publicPem: formatPem("PUBLIC KEY", arrayBufferToBase64(publicKey), false),
      privatePem: formatPem("PRIVATE KEY", arrayBufferToBase64(privateKey), true),
    };
  }

  async function importPublicKey(pem) {
    const subtle = ensureSubtle();
    return subtle.importKey(
      "spki",
      pemBodyToArrayBuffer(pem),
      { name: "RSA-OAEP", hash: "SHA-256" },
      true,
      ["encrypt"],
    );
  }

  async function importPrivateKey(pem) {
    const subtle = ensureSubtle();
    return subtle.importKey(
      "pkcs8",
      pemBodyToArrayBuffer(pem),
      { name: "RSA-OAEP", hash: "SHA-256" },
      true,
      ["decrypt"],
    );
  }

  async function encryptTextWithPublicKeyPem(publicPem, plaintext) {
    const subtle = ensureSubtle();
    const publicKey = await importPublicKey(publicPem);
    const ciphertext = await subtle.encrypt(
      { name: "RSA-OAEP" },
      publicKey,
      textEncoder.encode(String(plaintext)),
    );
    return arrayBufferToBase64(ciphertext);
  }

  async function decryptBase64WithPrivateKeyPem(privatePem, base64Ciphertext) {
    const subtle = ensureSubtle();
    const privateKey = await importPrivateKey(privatePem);
    const plain = await subtle.decrypt(
      { name: "RSA-OAEP" },
      privateKey,
      base64ToArrayBuffer(base64Ciphertext),
    );
    return textDecoder.decode(plain);
  }

  async function publicKeyFingerprint(publicPem) {
    const subtle = ensureSubtle();
    const digest = await subtle.digest("SHA-256", pemBodyToArrayBuffer(publicPem));
    return Array.from(new Uint8Array(digest))
      .map((byte) => byte.toString(16).padStart(2, "0"))
      .join("");
  }

  function storageKey(manv) {
    return `${KEY_PREFIX}${String(manv || "").toUpperCase()}`;
  }

  function getPrivateKeyRecord(manv) {
    try {
      const raw = sessionStorage.getItem(storageKey(manv));
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  }

  async function storePrivateKey(manv, publicPem, privatePem) {
    const record = {
      manv: String(manv || "").toUpperCase(),
      publicKeyFingerprint: await publicKeyFingerprint(publicPem),
      privatePem: normalizePem(privatePem),
      storedAt: new Date().toISOString(),
    };
    sessionStorage.setItem(storageKey(manv), JSON.stringify(record));
    return record;
  }

  async function importPrivateKeyForEmployee(manv, publicPem, privatePem) {
    const normalizedPrivatePem = normalizePem(privatePem);
    if (!normalizedPrivatePem) {
      throw new Error("Private key PEM content is required.");
    }

    const publicKey = await importPublicKey(publicPem);
    const privateKey = await importPrivateKey(normalizedPrivatePem);
    const subtle = ensureSubtle();
    const probe = textEncoder.encode(`lab4-key-check:${String(manv || "").toUpperCase()}`);
    const encryptedProbe = await subtle.encrypt({ name: "RSA-OAEP" }, publicKey, probe);
    const decryptedProbe = await subtle.decrypt({ name: "RSA-OAEP" }, privateKey, encryptedProbe);

    if (textDecoder.decode(decryptedProbe) !== textDecoder.decode(probe)) {
      throw new Error("The imported private key does not match the current employee public key.");
    }

    return storePrivateKey(manv, publicPem, normalizedPrivatePem);
  }

  async function getPrivateKeyForEmployee(manv, publicPem) {
    const record = getPrivateKeyRecord(manv);
    if (!record || !record.privatePem) {
      return null;
    }
    if (!publicPem) {
      return record.privatePem;
    }

    const expectedFingerprint = await publicKeyFingerprint(publicPem);
    return record.publicKeyFingerprint === expectedFingerprint ? record.privatePem : null;
  }

  async function hasPrivateKeyForEmployee(manv, publicPem) {
    return Boolean(await getPrivateKeyForEmployee(manv, publicPem));
  }

  async function tryDecryptForEmployee(manv, publicPem, ciphertextBase64) {
    if (!ciphertextBase64) {
      return null;
    }

    const privatePem = await getPrivateKeyForEmployee(manv, publicPem);
    if (!privatePem) {
      return null;
    }

    try {
      return await decryptBase64WithPrivateKeyPem(privatePem, ciphertextBase64);
    } catch {
      return null;
    }
  }

  function clearPrivateKeyForEmployee(manv) {
    sessionStorage.removeItem(storageKey(manv));
  }

  function clearAllPrivateKeys() {
    const keysToRemove = [];
    for (let i = 0; i < sessionStorage.length; i += 1) {
      const key = sessionStorage.key(i);
      if (key && key.startsWith(KEY_PREFIX)) {
        keysToRemove.push(key);
      }
    }
    keysToRemove.forEach((key) => sessionStorage.removeItem(key));
  }

  function downloadPrivateKey(manv, privatePem) {
    const blob = new Blob([normalizePem(privatePem)], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `${String(manv || "employee").toUpperCase()}-private-key.pem`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function formatMoneyFromPlaintext(value) {
    if (value == null || value === "") {
      return "-";
    }
    const numeric = Number(value);
    if (Number.isFinite(numeric)) {
      return `${numeric.toLocaleString("en-US")} VND`;
    }
    return value;
  }

  return {
    sha1Hex,
    generateEmployeeKeyMaterial,
    encryptTextWithPublicKeyPem,
    decryptBase64WithPrivateKeyPem,
    storePrivateKey,
    importPrivateKeyForEmployee,
    getPrivateKeyRecord,
    getPrivateKeyForEmployee,
    hasPrivateKeyForEmployee,
    tryDecryptForEmployee,
    clearPrivateKeyForEmployee,
    clearAllPrivateKeys,
    downloadPrivateKey,
    formatMoneyFromPlaintext,
    publicKeyFingerprint,
  };
})();

globalThis.CryptoLab4 = CryptoLab4;
