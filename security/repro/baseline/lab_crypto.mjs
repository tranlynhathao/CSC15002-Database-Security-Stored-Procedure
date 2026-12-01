// Helper for reproducing baseline (coursework) findings.
// It uses the same Web Crypto parameters as the baseline browser code and loads the
// real decodeVerifiedGradePayload() from the baseline grades.js, so the integrity
// check that is exercised here is the one the browser runs.
//
// Usage:
//   node lab_crypto.mjs keygen <outDir>
//   node lab_crypto.mjs sha1-utf16le <password>
//   node lab_crypto.mjs encrypt <publicPemFile> <plaintext>
//   node lab_crypto.mjs browser-verify-grade <gradesJs> <privatePemFile> <ciphertextB64> <masv> <mahp> <manv>
//   node lab_crypto.mjs fingerprint <publicPem>

import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { createHash } from "node:crypto";
import vm from "node:vm";

const subtle = globalThis.crypto.subtle;
const OAEP = { name: "RSA-OAEP", hash: "SHA-256" };

const b64 = (buf) => Buffer.from(buf).toString("base64");
const pemBody = (pem) => pem.replace(/-----(BEGIN|END) [A-Z ]+-----/g, "").replace(/\s+/g, "");

async function keygen(outDir) {
  const kp = await subtle.generateKey(
    { ...OAEP, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) },
    true,
    ["encrypt", "decrypt"],
  );
  const spki = b64(await subtle.exportKey("spki", kp.publicKey));
  const pkcs8 = b64(await subtle.exportKey("pkcs8", kp.privateKey));
  mkdirSync(outDir, { recursive: true, mode: 0o700 });
  // Single-line public PEM, exactly like the baseline formatPem(label, body, false).
  writeFileSync(`${outDir}/public.pem`, `-----BEGIN PUBLIC KEY-----${spki}-----END PUBLIC KEY-----`);
  writeFileSync(`${outDir}/private.pem`, `-----BEGIN PRIVATE KEY-----\n${pkcs8}\n-----END PRIVATE KEY-----\n`, {
    mode: 0o600,
  });
}

async function encrypt(publicPemFile, plaintext) {
  const der = Buffer.from(pemBody(readFileSync(publicPemFile, "utf8")), "base64");
  const key = await subtle.importKey("spki", der, OAEP, false, ["encrypt"]);
  return b64(await subtle.encrypt({ name: "RSA-OAEP" }, key, new TextEncoder().encode(plaintext)));
}

async function decrypt(privatePemFile, ciphertextB64) {
  const der = Buffer.from(pemBody(readFileSync(privatePemFile, "utf8")), "base64");
  const key = await subtle.importKey("pkcs8", der, OAEP, false, ["decrypt"]);
  const plain = await subtle.decrypt({ name: "RSA-OAEP" }, key, Buffer.from(ciphertextB64, "base64"));
  return new TextDecoder().decode(plain);
}

function loadBrowserVerifier(gradesJsPath) {
  const src = readFileSync(gradesJsPath, "utf8");
  const pick = (name) => {
    const start = src.indexOf(`function ${name}(`);
    if (start < 0) throw new Error(`${name} not found in ${gradesJsPath}`);
    let depth = 0;
    for (let i = src.indexOf("{", start); i < src.length; i++) {
      if (src[i] === "{") depth++;
      if (src[i] === "}" && --depth === 0) return src.slice(start, i + 1);
    }
    throw new Error(`unbalanced braces in ${name}`);
  };
  const ctx = vm.createContext({});
  vm.runInContext(`${pick("normalizeCode")}\n${pick("decodeVerifiedGradePayload")}`, ctx);
  return ctx.decodeVerifiedGradePayload;
}

const [cmd, ...args] = process.argv.slice(2);
switch (cmd) {
  case "keygen":
    await keygen(args[0]);
    break;
  case "sha1-utf16le":
    console.log(createHash("sha1").update(Buffer.from(args[0], "utf16le")).digest("hex").toUpperCase());
    break;
  case "encrypt":
    console.log(await encrypt(args[0], args[1]));
    break;
  case "browser-verify-grade": {
    const [gradesJs, privateFile, ct, masv, mahp, manv] = args;
    const verify = loadBrowserVerifier(gradesJs);
    const plaintext = await decrypt(privateFile, ct);
    console.log(JSON.stringify({ decryptedPayload: JSON.parse(plaintext), browserResult: verify({ manv }, { masv, mahp }, plaintext) }));
    break;
  }
  case "fingerprint":
    console.log(createHash("sha256").update(pemBody(args[0])).digest("hex").slice(0, 16));
    break;
  default:
    console.error("unknown command");
    process.exit(2);
}
