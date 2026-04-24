let employeesData = [];
const EMPLOYEE_CODE_PATTERN = /^[A-Za-z0-9_-]+$/;
const KEY_REPAIR_WARNING =
  "This will generate a new RSA-2048 key pair in this browser and update only NHANVIEN.PUBKEY for the signed-in employee. Existing LUONG/DIEMTHI encrypted with the old key cannot be decrypted with the new key unless those values are re-encrypted. Continue?";

window.addEventListener("DOMContentLoaded", async () => {
  await requireAuth();
  await loadEmployees();
  wireModal();
});

async function loadEmployees() {
  showLoading();
  try {
    const response = await api.get("/api/employees");
    if (response && response.success) {
      employeesData = response.data || [];
      await renderEmployees(employeesData);
    } else {
      showToast(response?.message || "Unable to load the employee list.", "error");
    }
  } catch {
    showToast("Unable to connect to the server.", "error");
  } finally {
    hideLoading();
  }
}

async function renderEmployees(employees) {
  const tableBody = document.getElementById("employeeTableBody");
  if (!tableBody) return;
  const signedInEmployee = getCurrentEmployee();

  if (!employees.length) {
    tableBody.innerHTML = `
      <tr><td colspan="8">
        <div class="empty-state">
          <div class="icon">EMP</div>
          <p>No employees are available.</p>
        </div>
      </td></tr>`;
    return;
  }

  const rows = await Promise.all(
    employees.map(async (employee) => {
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
      const salaryLabel = decryptedSalary
        ? CryptoLab4.formatMoneyFromPlaintext(decryptedSalary)
        : publicKeyState.valid
          ? "Encrypted - key unavailable"
          : "Encrypted - employee public key invalid";
      const publicKeyLabel = publicKeyState.valid ? "Valid Lab 04 key" : "Invalid / truncated";
      const keyLabel = hasPrivateKey ? "Available in session" : "Not in this session";
      const exportButton = hasPrivateKey
        ? `<button class="btn btn-sm btn-secondary" onclick="exportPrivateKey('${encodeURIComponent(employee.manv)}')">Export Key</button>`
        : "";
      const repairButton =
        normalizeCode(signedInEmployee?.manv) === normalizeCode(employee.manv)
          ? `<button class="btn btn-sm btn-primary" onclick="repairOwnEmployeeKey('${encodeURIComponent(employee.manv)}')">${publicKeyState.valid ? "Regenerate Key" : "Repair Key"}</button>`
          : "";
      const actions = [repairButton, exportButton].filter(Boolean).join(" ");

      return `
        <tr>
          <td><span class="badge badge-primary">${escapeHtml(employee.manv)}</span></td>
          <td>${escapeHtml(employee.hoten)}</td>
          <td>${escapeHtml(employee.email || "-")}</td>
          <td>${escapeHtml(employee.tendn || "-")}</td>
          <td>${escapeHtml(salaryLabel)}</td>
          <td><span class="badge ${publicKeyState.valid ? "badge-success" : "badge-danger"}" title="${escapeHtml(publicKeyState.message)}">${escapeHtml(publicKeyLabel)}</span></td>
          <td><span class="badge ${hasPrivateKey ? "badge-success" : "badge-encrypt"}">${escapeHtml(keyLabel)}</span></td>
          <td class="actions">${actions || "-"}</td>
        </tr>
      `;
    }),
  );

  tableBody.innerHTML = rows.join("");
}

function openAddEmployeeModal() {
  clearFieldErrors("employeeModal");
  document.getElementById("formEmployeeManv").value = "";
  document.getElementById("formEmployeeHoten").value = "";
  document.getElementById("formEmployeeEmail").value = "";
  document.getElementById("formEmployeeLuong").value = "";
  document.getElementById("formEmployeeTendn").value = "";
  document.getElementById("formEmployeePassword").value = "";
  openModal("employeeModal");
  document.getElementById("formEmployeeManv").focus();
}

function validateEmployeeForm() {
  clearFieldErrors("employeeModal");

  const manvField = document.getElementById("formEmployeeManv");
  const hotenField = document.getElementById("formEmployeeHoten");
  const emailField = document.getElementById("formEmployeeEmail");
  const luongField = document.getElementById("formEmployeeLuong");
  const tendnField = document.getElementById("formEmployeeTendn");
  const passwordField = document.getElementById("formEmployeePassword");

  const payload = {
    manv: manvField.value.trim().toUpperCase(),
    hoten: hotenField.value.trim(),
    email: emailField.value.trim(),
    luongPlain: luongField.value.trim(),
    tendn: tendnField.value.trim(),
    password: passwordField.value,
  };

  let hasError = false;

  if (!payload.manv) {
    setFieldError(manvField, "Employee ID is required.");
    hasError = true;
  } else if (!EMPLOYEE_CODE_PATTERN.test(payload.manv)) {
    setFieldError(manvField, "Employee ID may contain only letters, numbers, hyphens, and underscores.");
    hasError = true;
  }

  if (!payload.hoten) {
    setFieldError(hotenField, "Full name is required.");
    hasError = true;
  }

  if (!payload.email) {
    setFieldError(emailField, "Email is required.");
    hasError = true;
  } else if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(payload.email)) {
    setFieldError(emailField, "Email format is invalid.");
    hasError = true;
  }

  if (!payload.luongPlain) {
    setFieldError(luongField, "Salary is required.");
    hasError = true;
  } else if (!/^\d+(\.\d{1,2})?$/.test(payload.luongPlain)) {
    setFieldError(luongField, "Salary must be a valid number with at most 2 decimals.");
    hasError = true;
  }

  if (!payload.tendn) {
    setFieldError(tendnField, "Username is required.");
    hasError = true;
  } else if (/\s/.test(payload.tendn)) {
    setFieldError(tendnField, "Username must not contain spaces.");
    hasError = true;
  }

  if (!payload.password) {
    setFieldError(passwordField, "Password is required.");
    hasError = true;
  } else if (payload.password.length < 6) {
    setFieldError(passwordField, "Password must be at least 6 characters long.");
    hasError = true;
  }

  if (hasError) {
    const firstInvalid = document.querySelector("#employeeModal .input-invalid");
    if (firstInvalid) firstInvalid.focus();
    return null;
  }

  return payload;
}

function wireModal() {
  document.getElementById("formEmployeeAction").addEventListener("click", async () => {
    const payload = validateEmployeeForm();
    if (!payload) return;

    showLoading();
    try {
      const keyMaterial = await CryptoLab4.generateEmployeeKeyMaterial();
      const mkHash = await CryptoLab4.sha1Hex(payload.password);
      const luongEncrypted = await CryptoLab4.encryptTextWithPublicKeyPem(keyMaterial.publicPem, payload.luongPlain);

      const response = await api.post("/api/employees", {
        manv: payload.manv,
        hoten: payload.hoten,
        email: payload.email,
        luongEncrypted,
        tendn: payload.tendn,
        mkHash,
        pub: keyMaterial.publicPem,
      });

      if (response && response.success) {
        await CryptoLab4.storePrivateKey(payload.manv, keyMaterial.publicPem, keyMaterial.privatePem);
        CryptoLab4.downloadPrivateKey(payload.manv, keyMaterial.privatePem);
        closeModal("employeeModal");
        showToast(
          "Employee created successfully. The private key is available only in this browser session and was downloaded as a PEM backup.",
          "success",
          5000,
        );
        await loadEmployees();
      } else {
        showModalError("employeeModal", response?.message || "Unable to create the employee.");
      }
    } catch (error) {
      showModalError("employeeModal", error?.message || "Unable to encrypt and create the employee.");
    } finally {
      hideLoading();
    }
  });

  document.getElementById("employeeModal").addEventListener("click", (event) => {
    if (event.target === event.currentTarget) closeModal("employeeModal");
  });
}

function exportPrivateKey(encodedManv) {
  const manv = decodeURIComponent(encodedManv);
  const record = CryptoLab4.getPrivateKeyRecord(manv);
  if (!record?.privatePem) {
    showToast("No private key is available in this browser session for this employee.", "warn");
    return;
  }
  CryptoLab4.downloadPrivateKey(manv, record.privatePem);
}

function normalizeCode(value) {
  return String(value || "").trim().toUpperCase();
}

async function repairOwnEmployeeKey(encodedManv) {
  const manv = decodeURIComponent(encodedManv);
  const signedInEmployee = getCurrentEmployee();
  if (!signedInEmployee?.manv || normalizeCode(signedInEmployee.manv) !== normalizeCode(manv)) {
    showToast("You may only regenerate the Lab 04 RSA key pair for the signed-in employee.", "warn", 4500);
    return;
  }

  if (!confirmAction(KEY_REPAIR_WARNING)) {
    return;
  }

  showLoading();
  try {
    const keyMaterial = await CryptoLab4.generateEmployeeKeyMaterial();
    const response = await api.put(`/api/employees/${encodeURIComponent(manv)}/pubkey`, {
      pub: keyMaterial.publicPem,
    });

    if (response && response.success) {
      await CryptoLab4.storePrivateKey(manv, keyMaterial.publicPem, keyMaterial.privatePem);
      CryptoLab4.downloadPrivateKey(manv, keyMaterial.privatePem);
      showToast(
        response.message ||
          "A new Lab 04 RSA key pair was generated. Existing salary/grade ciphertext encrypted with the old key must be re-encrypted if you still need to decrypt it.",
        "success",
        6000,
      );
      await requireAuth();
      await loadEmployees();
    } else {
      showToast(response?.message || "Unable to regenerate the Lab 04 RSA key pair.", "error", 5000);
    }
  } catch (error) {
    showToast(error?.message || "Unable to regenerate the Lab 04 RSA key pair.", "error", 5000);
  } finally {
    hideLoading();
  }
}

window.openAddEmployeeModal = openAddEmployeeModal;
window.exportPrivateKey = exportPrivateKey;
window.repairOwnEmployeeKey = repairOwnEmployeeKey;
