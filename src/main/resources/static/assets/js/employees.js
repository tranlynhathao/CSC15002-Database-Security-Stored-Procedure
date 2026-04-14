let employeesData = [];
const EMPLOYEE_CODE_PATTERN = /^[A-Za-z0-9_-]+$/;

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

  if (!employees.length) {
    tableBody.innerHTML = `
      <tr><td colspan="7">
        <div class="empty-state">
          <div class="icon">EMP</div>
          <p>No employees are available.</p>
        </div>
      </td></tr>`;
    return;
  }

  const rows = await Promise.all(
    employees.map(async (employee) => {
      const hasPrivateKey = await CryptoLab4.hasPrivateKeyForEmployee(employee.manv, employee.pubkey);
      const decryptedSalary = await CryptoLab4.tryDecryptForEmployee(
        employee.manv,
        employee.pubkey,
        employee.luongEncrypted,
      );
      const salaryLabel = decryptedSalary
        ? CryptoLab4.formatMoneyFromPlaintext(decryptedSalary)
        : "Encrypted - key unavailable";
      const keyLabel = hasPrivateKey ? "Available in session" : "Not in this session";
      const exportButton = hasPrivateKey
        ? `<button class="btn btn-sm btn-secondary" onclick="exportPrivateKey('${encodeURIComponent(employee.manv)}')">Export Key</button>`
        : "";

      return `
        <tr>
          <td><span class="badge badge-primary">${escapeHtml(employee.manv)}</span></td>
          <td>${escapeHtml(employee.hoten)}</td>
          <td>${escapeHtml(employee.email || "-")}</td>
          <td>${escapeHtml(employee.tendn || "-")}</td>
          <td>${escapeHtml(salaryLabel)}</td>
          <td><span class="badge ${hasPrivateKey ? "badge-success" : "badge-encrypt"}">${escapeHtml(keyLabel)}</span></td>
          <td class="actions">${exportButton}</td>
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

window.openAddEmployeeModal = openAddEmployeeModal;
window.exportPrivateKey = exportPrivateKey;
