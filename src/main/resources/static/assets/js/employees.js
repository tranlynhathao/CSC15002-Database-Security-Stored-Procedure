let salaryTarget = null;

function flag(ok, yes, no) {
  return `<span class="badge ${ok ? "badge-success" : "badge-neutral"}">${escapeHtml(ok ? yes : no)}</span>`;
}

async function loadEmployees() {
  const tableBody = document.getElementById("employeeTableBody");
  const response = await api.get("/api/employees");
  if (!response?.success) {
    showToast(response?.message || "Unable to load the employee list.", "error");
    tableBody.innerHTML = '<tr><td colspan="8" class="text-center text-muted u-pad-32">Not available.</td></tr>';
    return;
  }
  tableBody.innerHTML = response.data
    .map(
      (employee) => `
      <tr>
        <td><span class="badge badge-primary">${escapeHtml(employee.manv)}</span></td>
        <td>${escapeHtml(employee.hoten)}</td>
        <td>${escapeHtml(employee.tendn)}</td>
        <td>${escapeHtml(employee.role)}${employee.active ? "" : " (inactive)"}</td>
        <td>${flag(employee.hasPublicKey, "Registered", "Not registered")}</td>
        <td>${flag(employee.hasSalary, "Set", "Not set")}</td>
        <td>${employee.passwordMigrationPending ? '<span class="badge badge-warn">Legacy SHA-1, migrates on next sign-in</span>' : flag(true, "Argon2id", "")}</td>
        <td class="text-right">
          <button class="btn btn-sm btn-secondary" data-action="openSalaryModal"
                  data-manv="${escapeHtml(employee.manv)}" data-hoten="${escapeHtml(employee.hoten)}"
                  ${employee.hasPublicKey ? "" : "disabled"}>Set salary</button>
        </td>
      </tr>`,
    )
    .join("");
}

function openAddEmployeeModal() {
  ["formEmployeeManv", "formEmployeeTendn", "formEmployeeHoten", "formEmployeeEmail", "formEmployeePassword"].forEach(
    (id) => (document.getElementById(id).value = ""),
  );
  document.getElementById("formEmployeeRole").value = "STAFF";
  openModal("employeeModal");
}

async function createEmployee() {
  const body = {
    manv: document.getElementById("formEmployeeManv").value.trim(),
    tendn: document.getElementById("formEmployeeTendn").value.trim(),
    hoten: document.getElementById("formEmployeeHoten").value.trim(),
    email: document.getElementById("formEmployeeEmail").value.trim(),
    role: document.getElementById("formEmployeeRole").value,
    initialPassword: document.getElementById("formEmployeePassword").value,
  };
  const response = await api.post("/api/employees", body);
  document.getElementById("formEmployeePassword").value = "";
  if (!response?.success) {
    showModalError("employeeModal", response?.message || "The employee could not be created.");
    return;
  }
  closeModal("employeeModal");
  showToast(response.message, "success", 5000);
  await loadEmployees();
}

function openSalaryModal(data) {
  salaryTarget = data.manv;
  document.getElementById("salaryTarget").textContent = `${data.hoten} (${data.manv})`;
  document.getElementById("formSalaryAmount").value = "";
  openModal("salaryModal");
}

async function saveSalary() {
  const amount = document.getElementById("formSalaryAmount").value.trim();
  if (!/^\d+(\.\d{1,2})?$/.test(amount)) {
    showModalError("salaryModal", "Enter a non-negative amount.");
    return;
  }
  try {
    // Fetch the target's public key together with the server's verification of its registration.
    const target = await api.get(`/api/employees/${encodeURIComponent(salaryTarget)}`);
    if (!target?.success) throw new Error(target?.message || "Unable to load the employee.");
    const ciphertext = await DbsecCrypto.encryptFor(target.data.publicKey, amount);
    const response = await api.put(`/api/employees/${encodeURIComponent(salaryTarget)}/salary`, { luongEncrypted: ciphertext });
    if (!response?.success) throw new Error(response?.message || "The salary could not be saved.");
    closeModal("salaryModal");
    showToast(response.message, "success");
    await loadEmployees();
  } catch (error) {
    showModalError("salaryModal", error?.message || "The salary could not be saved.");
  }
}

registerActions({ openAddEmployeeModal, createEmployee, openSalaryModal, saveSalary });

document.addEventListener("DOMContentLoaded", async () => {
  const me = await requireAuth();
  if (!me) return;
  if (me.role !== "ADMIN") {
    window.location.href = "/dashboard.html";
    return;
  }
  await loadEmployees();
});
