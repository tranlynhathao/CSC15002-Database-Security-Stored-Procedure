window.addEventListener("DOMContentLoaded", async () => {
  const employee = await requireAuth();
  if (!employee) return;

  wireKeyActions(employee);
  await loadDashboard(employee);
});

async function loadDashboard(employee) {
  showLoading();
  try {
    const [classesResponse, coursesResponse] = await Promise.all([api.get("/api/classes"), api.get("/api/courses")]);

    const classes = classesResponse?.success ? classesResponse.data || [] : [];
    const courses = coursesResponse?.success ? coursesResponse.data || [] : [];
    const totalStudents = classes.reduce((sum, item) => sum + (item.soSinhVien || 0), 0);
    const publicKeyState = await CryptoLab4.inspectEmployeePublicKey(employee.pubkey);
    const hasPrivateKey = publicKeyState.valid
      ? await CryptoLab4.hasPrivateKeyForEmployee(employee.manv, employee.pubkey)
      : false;
    const decryptedSalary = publicKeyState.valid
      ? await CryptoLab4.tryDecryptForEmployee(
          employee.manv,
          employee.pubkey,
          employee.luongEncrypted,
        )
      : null;

    document.getElementById("statClassCount").textContent = classes.length;
    document.getElementById("statStudentTotal").textContent = totalStudents;
    document.getElementById("statCourseCount").textContent = courses.length;
    document.getElementById("statPubkey").textContent = publicKeyState.valid
      ? hasPrivateKey
        ? "Private key available"
        : "Private key missing"
      : "Public key invalid";

    document.getElementById("infoManv").textContent = employee.manv || "-";
    document.getElementById("infoHoten").textContent = employee.hoten || "-";
    document.getElementById("infoEmail").textContent = employee.email || "-";
    document.getElementById("infoLuong").textContent = decryptedSalary
      ? CryptoLab4.formatMoneyFromPlaintext(decryptedSalary)
      : publicKeyState.valid
        ? "Encrypted - private key unavailable on this browser"
        : "Encrypted - employee public key invalid";
    document.getElementById("infoTendn").textContent = employee.tendn || "-";
    document.getElementById("infoPubkey").textContent = employee.pubkey ? `${employee.pubkey.slice(0, 80)}...` : "-";
    document.getElementById("infoKeyState").textContent = publicKeyState.valid
      ? hasPrivateKey
        ? "The matching private key is available only in the current browser session."
        : "The matching private key is not available in the current browser session, so client-side decryption is unavailable."
      : `${publicKeyState.message} Open Employee Management and regenerate the Lab 04 RSA key pair for this employee.`;
    document.getElementById("btnExportCurrentKey").disabled = !hasPrivateKey;
    document.getElementById("btnClearCurrentKey").disabled = !hasPrivateKey;
  } catch {
    showToast("Unable to load dashboard data.", "error");
  } finally {
    hideLoading();
  }
}

function wireKeyActions(employee) {
  const exportButton = document.getElementById("btnExportCurrentKey");
  const importButton = document.getElementById("btnImportCurrentKey");
  const clearButton = document.getElementById("btnClearCurrentKey");
  const fileInput = document.getElementById("currentKeyFileInput");

  exportButton?.addEventListener("click", () => {
    const record = CryptoLab4.getPrivateKeyRecord(employee.manv);
    if (!record?.privatePem) {
      showToast("No private key is available in this session for the current employee.", "warn");
      return;
    }
    CryptoLab4.downloadPrivateKey(employee.manv, record.privatePem);
  });

  importButton?.addEventListener("click", () => {
    fileInput?.click();
  });

  fileInput?.addEventListener("change", async (event) => {
    const [file] = Array.from(event.target.files || []);
    if (!file) {
      return;
    }

    showLoading();
    try {
      const pem = await file.text();
      await CryptoLab4.importPrivateKeyForEmployee(employee.manv, employee.pubkey, pem);
      showToast("Private key imported into the current browser session.", "success");
      await loadDashboard(employee);
    } catch (error) {
      showToast(error?.message || "Unable to import the selected private key.", "error", 4500);
    } finally {
      event.target.value = "";
      hideLoading();
    }
  });

  clearButton?.addEventListener("click", async () => {
    CryptoLab4.clearPrivateKeyForEmployee(employee.manv);
    showToast("The current employee private key was removed from this browser session.", "info");
    await loadDashboard(employee);
  });
}
