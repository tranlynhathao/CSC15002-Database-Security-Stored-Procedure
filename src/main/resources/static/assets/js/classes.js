let classesData = [];
const CLASS_CODE_PATTERN = /^[A-Za-z0-9_-]+$/;

document.addEventListener("DOMContentLoaded", async () => {
  await requireAuth();
  await loadClasses();
  wireModal();
});

async function loadClasses() {
  showLoading();
  try {
    const response = await api.get("/api/classes");
    if (response && response.success) {
      classesData = response.data || [];
      renderClasses(classesData);
      updateStats();
    } else {
      showToast(response?.message || "Unable to load the class list.", "error");
    }
  } catch {
    showToast("Unable to connect to the server.", "error");
  } finally {
    hideLoading();
  }
}

function renderClasses(classes) {
  const tableBody = document.getElementById("classTableBody");
  if (!tableBody) return;

  if (!classes.length) {
    tableBody.innerHTML = `
      <tr><td colspan="4">
        <div class="empty-state">
          <div class="icon">C</div>
          <p>You are not managing any classes yet.</p>
        </div>
      </td></tr>`;
    return;
  }

  tableBody.innerHTML = classes
    .map(
      (item) => `
        <tr>
          <td><span class="badge badge-primary">${escapeHtml(item.malop)}</span></td>
          <td>${escapeHtml(item.tenlop)}</td>
          <td><span class="badge badge-success">${item.soSinhVien || 0} students</span></td>
          <td class="actions">
            <button class="btn btn-sm btn-primary" data-action="goStudents"
                    data-malop="${escapeHtml(item.malop)}" data-tenlop="${escapeHtml(item.tenlop)}">
              Students
            </button>
            <button class="btn btn-sm btn-secondary" data-action="editClass"
                    data-malop="${escapeHtml(item.malop)}" data-tenlop="${escapeHtml(item.tenlop)}">
              Edit
            </button>
            <button class="btn btn-sm btn-danger" data-action="deleteClass" data-malop="${escapeHtml(item.malop)}">
              Delete
            </button>
          </td>
        </tr>
      `,
    )
    .join("");
}

function updateStats() {
  const classCountElement = document.getElementById("statClassCount");
  const studentTotalElement = document.getElementById("statStudentTotal");

  if (classCountElement) classCountElement.textContent = classesData.length;
  if (studentTotalElement) {
    studentTotalElement.textContent = classesData.reduce((sum, item) => sum + (item.soSinhVien || 0), 0);
  }
}

function goStudents(encodedMalop, encodedTenlop) {
  sessionStorage.setItem("selectedMalop", decodeURIComponent(encodedMalop));
  sessionStorage.setItem("selectedTenlop", decodeURIComponent(encodedTenlop));
  window.location.href = "/students.html";
}

function openAddModal() {
  clearFieldErrors("classModal");
  document.getElementById("modalClassTitle").textContent = "Add New Class";
  document.getElementById("formMalop").value = "";
  document.getElementById("formMalop").disabled = false;
  document.getElementById("formTenlop").value = "";
  document.getElementById("formClassAction").dataset.mode = "add";
  openModal("classModal");
  document.getElementById("formMalop").focus();
}

function editClass(encodedMalop, encodedTenlop) {
  clearFieldErrors("classModal");
  document.getElementById("modalClassTitle").textContent = "Update Class";
  document.getElementById("formMalop").value = decodeURIComponent(encodedMalop);
  document.getElementById("formMalop").disabled = true;
  document.getElementById("formTenlop").value = decodeURIComponent(encodedTenlop);
  document.getElementById("formClassAction").dataset.mode = "edit";
  openModal("classModal");
  document.getElementById("formTenlop").focus();
}

async function deleteClass(encodedMalop) {
  const malop = decodeURIComponent(encodedMalop);
  if (!confirmAction(`Are you sure you want to delete class "${malop}"?\nAll students must be removed first.`)) return;

  showLoading();
  try {
    const response = await api.delete(`/api/classes/${encodeURIComponent(malop)}`);
    if (response && response.success) {
      showToast(response.message || "Class deleted successfully.", "success");
      await loadClasses();
    } else {
      showToast(response?.message || "Unable to delete the class.", "error");
    }
  } catch {
    showToast("Unable to connect to the server.", "error");
  } finally {
    hideLoading();
  }
}

function validateClassForm() {
  clearFieldErrors("classModal");

  const classIdField = document.getElementById("formMalop");
  const classNameField = document.getElementById("formTenlop");
  const malop = classIdField.value.trim().toUpperCase();
  const tenlop = classNameField.value.trim();
  let hasError = false;

  if (!malop) {
    setFieldError(classIdField, "Class ID is required.");
    hasError = true;
  } else if (!CLASS_CODE_PATTERN.test(malop)) {
    setFieldError(classIdField, "Class ID may contain only letters, numbers, hyphens, and underscores.");
    hasError = true;
  }

  if (!tenlop) {
    setFieldError(classNameField, "Class name is required.");
    hasError = true;
  }

  if (hasError) {
    const firstInvalid = document.querySelector("#classModal .input-invalid");
    if (firstInvalid) firstInvalid.focus();
    return null;
  }

  return { malop, tenlop };
}

function wireModal() {
  document.getElementById("formClassAction").addEventListener("click", async () => {
    const mode = document.getElementById("formClassAction").dataset.mode;
    const payload = validateClassForm();
    if (!payload) return;

    showLoading();
    try {
      const response =
        mode === "add"
          ? await api.post("/api/classes", payload)
          : await api.put(`/api/classes/${encodeURIComponent(payload.malop)}`, payload);

      if (response && response.success) {
        closeModal("classModal");
        showToast(response.message || "Operation completed successfully.", "success");
        await loadClasses();
      } else {
        showModalError("classModal", response?.message || "Operation failed.");
      }
    } catch {
      showModalError("classModal", "Unable to connect to the server.");
    } finally {
      hideLoading();
    }
  });

  document.getElementById("classModal").addEventListener("click", (event) => {
    if (event.target === event.currentTarget) closeModal("classModal");
  });
}

// Values come from data-* attributes (HTML-escaped), never from inline JavaScript strings.
registerActions({
  openAddModal,
  goStudents: (d) => goStudents(encodeURIComponent(d.malop), encodeURIComponent(d.tenlop)),
  editClass: (d) => editClass(encodeURIComponent(d.malop), encodeURIComponent(d.tenlop)),
  deleteClass: (d) => deleteClass(encodeURIComponent(d.malop)),
});
