const CryptoLab4 = (() => {
  const KEY_PREFIX = "LAB4_PRIVATE_KEY::";
  const textEncoder = new TextEncoder();
  const textDecoder = new TextDecoder();
  const RSA_OAEP_SHA256 = { name: "RSA-OAEP", hash: "SHA-256" };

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

  function stripUtf8Bom(value) {
    return String(value || "").replace(/^(?:\uFEFF|\u00EF\u00BB\u00BF)/, "");
  }

  function decodeHtmlEntities(value) {
    return String(value || "")
      .replace(/&lt;/gi, "<")
      .replace(/&gt;/gi, ">")
      .replace(/&amp;/gi, "&")
      .replace(/&quot;/gi, '"')
      .replace(/&#39;/gi, "'");
  }

  function decodeDataUrlToText(value) {
    const normalized = stripUtf8Bom(value).trim();
    if (!/^data:/i.test(normalized)) {
      return normalized;
    }

    const commaIndex = normalized.indexOf(",");
    if (commaIndex < 0) {
      throw new Error("Invalid PEM file.");
    }

    const metadata = normalized.slice(0, commaIndex);
    const payload = normalized.slice(commaIndex + 1);
    if (/;base64/i.test(metadata)) {
      return decodeBase64ToBinary(normalizeBase64(payload));
    }
    try {
      return decodeURIComponent(payload);
    } catch {
      throw new Error("Invalid PEM file.");
    }
  }

  function normalizePemText(value) {
    return stripUtf8Bom(decodeHtmlEntities(decodeDataUrlToText(value)))
      .replace(/\\r\\n/g, "\n")
      .replace(/\\n/g, "\n")
      .replace(/\\r/g, "\n")
      .replace(/\r\n/g, "\n")
      .replace(/\r/g, "\n")
      .trim();
  }

  function normalizeBase64(base64) {
    let normalized = stripUtf8Bom(base64).replace(/\s+/g, "");
    if (!normalized) {
      throw new Error("Invalid PEM file.");
    }

    normalized = normalized.replace(/-/g, "+").replace(/_/g, "/");

    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(normalized)) {
      throw new Error("Invalid PEM file.");
    }

    const remainder = normalized.length % 4;
    if (remainder === 1) {
      throw new Error("Invalid PEM file.");
    }
    if (remainder > 0) {
      normalized = normalized.padEnd(normalized.length + (4 - remainder), "=");
    }

    return normalized;
  }

  function decodeBase64ToBinary(base64) {
    try {
      return atob(base64);
    } catch {
      throw new Error("Invalid PEM file.");
    }
  }

  function base64ToArrayBuffer(base64) {
    const normalized = String(base64 || "").trim();
    if (!normalized) {
      return new ArrayBuffer(0);
    }

    const binary = decodeBase64ToBinary(normalizeBase64(normalized));
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  }

  function normalizePem(pem) {
    return normalizePemText(pem);
  }

  function labelError(expectedLabel) {
    if (expectedLabel === "PRIVATE KEY") {
      return "This is not a PRIVATE KEY file.";
    }
    if (expectedLabel === "PUBLIC KEY") {
      return "This is not a PUBLIC KEY file.";
    }
    return "Invalid PEM file.";
  }

  function invalidEmployeePublicKeyMessage() {
    return "Invalid employee public key. Please recreate or update this employee's public key.";
  }

  function repairEmployeePublicKeyMessage() {
    return "This employee does not have a valid RSA public key. Please create a new key pair for this employee or recreate the employee after running the PUBKEY migration.";
  }

  function truncatedEmployeePublicKeyMessage() {
    return "The employee public key is invalid or truncated. Please recreate/update this employee key after running the PUBKEY VARCHAR(MAX) migration.";
  }

  function privateKeyImportMessages() {
    return new Set([
      "Invalid PEM file.",
      "This is not a PRIVATE KEY file.",
      "This is not a PUBLIC KEY file.",
      "Private key format is not supported. Please import the unencrypted Lab 04 private key PEM exported by this app.",
      "Public key format is not supported for RSA-OAEP SHA-256.",
      "Encrypted private key PEM is not supported yet. Please import the unencrypted Lab 04 private key PEM exported by this app.",
      "Private key algorithm does not match RSA-OAEP SHA-256.",
      "Public key algorithm does not match RSA-OAEP SHA-256.",
      "The selected key does not match this employee.",
      invalidEmployeePublicKeyMessage(),
      truncatedEmployeePublicKeyMessage(),
    ]);
  }

  function mapPublicKeyError(error, originalValue) {
    const message = error instanceof Error ? error.message : "";
    if (message === truncatedEmployeePublicKeyMessage() || message === invalidEmployeePublicKeyMessage()) {
      return new Error(message);
    }

    const normalizedOriginal = normalizePemText(originalValue);
    const looksPem = /PUBLIC KEY/i.test(normalizedOriginal);
    const hasBegin = /-----BEGIN [^-]+-----/.test(normalizedOriginal);
    const hasEnd = /-----END [^-]+-----/.test(normalizedOriginal);

    if (
      (looksPem && (!hasBegin || !hasEnd)) ||
      looksPem ||
      message === "Invalid PEM file." ||
      /^[A-Za-z0-9+/=_-]+$/.test(normalizedOriginal)
    ) {
      return new Error(truncatedEmployeePublicKeyMessage());
    }

    return new Error(invalidEmployeePublicKeyMessage());
  }

  function parsePem(pemText, expectedLabel) {
    const normalized = normalizePemText(pemText);
    if (!normalized) {
      throw new Error("Invalid PEM file.");
    }

    if (/-----BEGIN ENCRYPTED PRIVATE KEY-----/.test(normalized)) {
      throw new Error(
        "Encrypted private key PEM is not supported yet. Please import the unencrypted Lab 04 private key PEM exported by this app.",
      );
    }

    const hasPemBegin = /-----BEGIN [^-]+-----/.test(normalized);
    const hasPemEnd = /-----END [^-]+-----/.test(normalized);

    if (hasPemBegin || hasPemEnd) {
      if (!hasPemBegin || !hasPemEnd) {
        if (expectedLabel === "PUBLIC KEY") {
          throw new Error(truncatedEmployeePublicKeyMessage());
        }
        throw new Error("Invalid PEM file.");
      }

      const beginMatch = normalized.match(/-----BEGIN ([^-]+)-----/);
      const endMatch = normalized.match(/-----END ([^-]+)-----/);
      if (!beginMatch || !endMatch) {
        throw new Error("Invalid PEM file.");
      }

      const label = beginMatch[1].trim();
      if (label !== endMatch[1].trim()) {
        throw new Error("Invalid PEM file.");
      }

      if (expectedLabel && label !== expectedLabel) {
        if (expectedLabel === "PRIVATE KEY" && /PRIVATE KEY$/.test(label)) {
          throw new Error(
            "Private key format is not supported. Please import the unencrypted Lab 04 private key PEM exported by this app.",
          );
        }
        if (expectedLabel === "PUBLIC KEY" && /PUBLIC KEY$/.test(label)) {
          throw new Error("Public key format is not supported for RSA-OAEP SHA-256.");
        }
        throw new Error(labelError(expectedLabel));
      }

      const body = normalizeBase64(
        normalized
          .replace(/-----BEGIN [^-]+-----/g, "")
          .replace(/-----END [^-]+-----/g, "")
          .replace(/\s+/g, ""),
      );

      return {
        label,
        normalizedPem: formatPem(label, body, true),
        base64Body: body,
        arrayBuffer: base64ToArrayBuffer(body),
      };
    }

    const rawBase64 = normalizeBase64(normalized);
    return {
      label: expectedLabel || "BINARY KEY",
      normalizedPem: formatPem(expectedLabel || "BINARY KEY", rawBase64, true),
      base64Body: rawBase64,
      arrayBuffer: base64ToArrayBuffer(rawBase64),
    };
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
    if (!String(pem || "").trim()) {
      throw new Error(invalidEmployeePublicKeyMessage());
    }
    try {
      const parsed = parsePem(pem, "PUBLIC KEY");
      return await subtle.importKey("spki", parsed.arrayBuffer, RSA_OAEP_SHA256, true, ["encrypt"]);
    } catch (error) {
      if (error instanceof Error && error.message === "Public key algorithm does not match RSA-OAEP SHA-256.") {
        throw new Error(truncatedEmployeePublicKeyMessage());
      }
      throw mapPublicKeyError(error, pem);
    }
  }

  async function importPrivateKey(pem) {
    const subtle = ensureSubtle();
    const parsed = parsePem(pem, "PRIVATE KEY");
    try {
      return await subtle.importKey("pkcs8", parsed.arrayBuffer, RSA_OAEP_SHA256, true, ["decrypt"]);
    } catch {
      throw new Error("Private key algorithm does not match RSA-OAEP SHA-256.");
    }
  }

  async function inspectEmployeePublicKey(publicPem) {
    if (!String(publicPem || "").trim()) {
      return { valid: false, message: repairEmployeePublicKeyMessage() };
    }

    try {
      await importPublicKey(publicPem);
      return { valid: true, message: "Valid Lab 04 RSA public key." };
    } catch (error) {
      const message =
        error instanceof Error &&
        (error.message === truncatedEmployeePublicKeyMessage() ||
          error.message === invalidEmployeePublicKeyMessage())
          ? error.message
          : repairEmployeePublicKeyMessage();
      return { valid: false, message };
    }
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
    const digest = await subtle.digest("SHA-256", parsePem(publicPem, "PUBLIC KEY").arrayBuffer);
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
    const parsedPrivateKey = parsePem(privatePem, "PRIVATE KEY");
    const record = {
      manv: String(manv || "").toUpperCase(),
      publicKeyFingerprint: await publicKeyFingerprint(publicPem),
      privatePem: parsedPrivateKey.normalizedPem,
      storedAt: new Date().toISOString(),
    };
    sessionStorage.setItem(storageKey(manv), JSON.stringify(record));
    return record;
  }

  async function importPrivateKeyForEmployee(manv, publicPem, privatePem) {
    const normalizedPrivatePem = parsePem(privatePem, "PRIVATE KEY").normalizedPem;
    if (!normalizedPrivatePem) {
      throw new Error("Private key PEM content is required.");
    }

    try {
      const publicKey = await importPublicKey(publicPem);
      const privateKey = await importPrivateKey(normalizedPrivatePem);
      const subtle = ensureSubtle();
      const probe = textEncoder.encode(`lab4-key-check:${String(manv || "").toUpperCase()}`);
      const encryptedProbe = await subtle.encrypt({ name: "RSA-OAEP" }, publicKey, probe);
      const decryptedProbe = await subtle.decrypt({ name: "RSA-OAEP" }, privateKey, encryptedProbe);

      if (textDecoder.decode(decryptedProbe) !== textDecoder.decode(probe)) {
        throw new Error("The selected key does not match this employee.");
      }
    } catch (error) {
      if (error instanceof Error) {
        if (privateKeyImportMessages().has(error.message)) {
          throw error;
        }
      }
      throw new Error("Unable to import the selected private key.");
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

    try {
      const expectedFingerprint = await publicKeyFingerprint(publicPem);
      return record.publicKeyFingerprint === expectedFingerprint ? record.privatePem : null;
    } catch {
      return null;
    }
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
    const normalizedPrivatePem = parsePem(privatePem, "PRIVATE KEY").normalizedPem;
    const blob = new Blob([`${normalizedPrivatePem}\n`], { type: "application/x-pem-file;charset=utf-8" });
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
    parsePem,
    inspectEmployeePublicKey,
  };
})();

globalThis.CryptoLab4 = CryptoLab4;
