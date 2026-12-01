let me = null;

function integrityBadge(status) {
  const span = document.createElement("span");
  span.className = `badge ${status === "VERIFIED" ? "badge-success" : status === "UNSIGNED" ? "badge-neutral" : "badge-danger"}`;
  span.textContent = status;
  return span;
}

function setCell(id, ...nodes) {
  const cell = document.getElementById(id);
  cell.replaceChildren(...nodes.map((node) => (typeof node === "string" ? document.createTextNode(node) : node)));
}

async function render() {
  me = await requireAuth();
  if (!me) return;

  setCell("infoManv", me.manv);
  setCell("infoHoten", me.hoten || "-");
  setCell("infoEmail", me.email || "-");
  setCell("infoTendn", me.tendn || "-");
  setCell("infoRole", me.role);

  const key = me.publicKey;
  if (!key?.value) {
    setCell("infoPubkey", integrityBadge("UNSIGNED"), " No key registered. Generate one below.");
  } else {
    setCell("infoPubkey", integrityBadge(key.integrity), ` version ${key.version}`);
  }

  const hasKey = key?.value ? await DbsecCrypto.hasKeyFor(me.manv, key.value) : false;
  setCell("infoKeyState", hasKey ? "Available (non-extractable)" : "Not available in this browser");

  const salary = me.salary;
  if (!salary?.value) {
    setCell("infoLuong", "Not set");
  } else if (salary.integrity !== "VERIFIED") {
    setCell("infoLuong", integrityBadge(salary.integrity), " The stored salary failed verification and is not shown.");
  } else if (!hasKey) {
    setCell("infoLuong", integrityBadge("VERIFIED"), " Encrypted. Import your private key to view it.");
  } else {
    try {
      const plaintext = await DbsecCrypto.decryptFor(me.manv, key.value, salary.value);
      const amount = Number(plaintext);
      setCell("infoLuong", integrityBadge("VERIFIED"), ` ${Number.isFinite(amount) ? amount.toLocaleString("en-US") + " VND" : plaintext}`);
    } catch {
      setCell("infoLuong", integrityBadge("VERIFIED"), " Encrypted to a different key than the one in this browser.");
    }
  }
}

async function generateKey() {
  if (me.publicKey?.value && !confirmAction("Replace your encryption key? Data encrypted to the current key will not be decryptable with the new key.")) {
    return;
  }
  showLoading();
  try {
    const { publicPem, backupPem } = await DbsecCrypto.generateKeyPair(me.manv);
    const response = await api.put("/api/employees/me/public-key", { publicKeyPem: publicPem });
    if (!response?.success) {
      await DbsecCrypto.forgetKey(me.manv);
      showToast(response?.message || "The key could not be registered.", "error", 5000);
      return;
    }
    DbsecCrypto.downloadBackup(me.manv, backupPem);
    showToast("Key registered. Keep the downloaded private key backup somewhere safe.", "success", 5000);
    await render();
  } catch (error) {
    showToast(error?.message || "Key generation failed.", "error", 5000);
  } finally {
    hideLoading();
  }
}

function importKey() {
  if (!me.publicKey?.value || me.publicKey.integrity !== "VERIFIED") {
    showToast("Register a verified public key first.", "warn");
    return;
  }
  document.getElementById("keyFileInput").click();
}

async function onKeyFileSelected(event) {
  const file = event.target.files?.[0];
  event.target.value = "";
  if (!file) return;
  try {
    await DbsecCrypto.importPrivateKey(me.manv, await file.text(), me.publicKey.value);
    showToast("Private key imported as a non-extractable key.", "success");
    await render();
  } catch (error) {
    showToast(error?.message || "The private key could not be imported.", "error", 5000);
  }
}

async function forgetKey() {
  await DbsecCrypto.forgetKey(me.manv);
  showToast("The private key was removed from this browser.", "info");
  await render();
}

async function onPasswordSubmit(event) {
  event.preventDefault();
  const currentPassword = document.getElementById("currentPassword").value;
  const newPassword = document.getElementById("newPassword").value;
  const response = await api.post("/api/auth/password", { currentPassword, newPassword });
  showToast(response?.message || "Password change failed.", response?.success ? "success" : "error", 4500);
  if (response?.success) event.target.reset();
}

registerActions({ generateKey, importKey, forgetKey });

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("keyFileInput").addEventListener("change", onKeyFileSelected);
  document.getElementById("passwordForm").addEventListener("submit", onPasswordSubmit);
  render().catch(() => showToast("Unable to load dashboard data.", "error"));
});
