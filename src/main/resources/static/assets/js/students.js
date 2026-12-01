let selectedClassId = "";
let selectedClassName = "";
let editingStudentId = null;
const STUDENT_CODE_PATTERN = /^[A-Za-z0-9_-]+$/;

document.addEventListener("DOMContentLoaded", async () => {
  selectedClassId = sessionStorage.getItem("selectedMalop") || "";
  selectedClassName = sessionStorage.getItem("selectedTenlop") || "";

  if (!selectedClassId) {
    window.location.href = "/classes.html";
    return;
  }

  await requireAuth();
  renderClassHeader();
  await loadStudents();
  wireModal();
});

function renderClassHeader() {
  const title = document.getElementById("classHeader");
  const breadcrumb = document.getElementById("breadcrumb");
  if (title) title.textContent = `Students in ${selectedClassName} (${selectedClassId})`;
  if (breadcrumb) breadcrumb.textContent = `Class Management > ${selectedClassName}`;
}

async function loadStudents() {
  showLoading();
  try {
    const response = await api.get(`/api/classes/${encodeURIComponent(selectedClassId)}/students`);
    if (response && response.success) {
      renderStudents(response.data || []);
    } else {
      showToast(response?.message || "Unable to load the student list.", "error");
    }
  } catch {
    showToast("Unable to connect to the server.", "error");
  } finally {
    hideLoading();
  }
}

function renderStudents(students) {
  const tableBody = document.getElementById("studentTableBody");
  if (!tableBody) return;

  if (!students.length) {
    tableBody.innerHTML = `
      <tr><td colspan="6">
        <div class="empty-state">
          <div class="icon">ST</div>
          <p>This class does not have any students yet.</p>
        </div>
      </td></tr>`;
    return;
  }

  tableBody.innerHTML = students
    .map(
      (student) => `
        <tr>
          <td><strong>${escapeHtml(student.masv)}</strong></td>
          <td>${escapeHtml(student.hoten)}</td>
          <td>${formatDate(student.ngaysinh)}</td>
          <td>${student.diachi ? escapeHtml(student.diachi) : '<span class="text-muted">-</span>'}</td>
          <td>${student.tendn ? escapeHtml(student.tendn) : '<span class="text-muted">-</span>'}</td>
          <td class="actions">
            <button class="btn btn-sm btn-success" data-action="goGrades"
                    data-masv="${escapeHtml(student.masv)}" data-hoten="${escapeHtml(student.hoten)}">
              Enter Grades
            </button>
            <button class="btn btn-sm btn-secondary" data-action="editStudent"
                    data-student="${escapeHtml(encodeURIComponent(JSON.stringify(student)))}">
              Edit
            </button>
            <button class="btn btn-sm btn-danger" data-action="deleteStudent"
                    data-masv="${escapeHtml(student.masv)}" data-hoten="${escapeHtml(student.hoten)}">
              Delete
            </button>
          </td>
        </tr>
      `,
    )
    .join("");
}

function goGrades(encodedMasv, encodedHoten) {
  sessionStorage.setItem("selectedMasv", decodeURIComponent(encodedMasv));
  sessionStorage.setItem("selectedHoten", decodeURIComponent(encodedHoten));
  window.location.href = "/grades.html";
}

function openAddModal() {
  editingStudentId = null;
  clearFieldErrors("studentModal");
  document.getElementById("modalStudentTitle").textContent = "Add New Student";
  clearStudentForm();
  document.getElementById("formMasv").disabled = false;
  document.getElementById("formMalop").value = selectedClassId;
  document.getElementById("formMalop").disabled = true;
  document.getElementById("pwdNote").textContent = "Required when creating a new record";
  openModal("studentModal");
  document.getElementById("formMasv").focus();
}

function editStudent(encodedStudent) {
  const student = JSON.parse(decodeURIComponent(encodedStudent));
  editingStudentId = student.masv;
  clearFieldErrors("studentModal");
  document.getElementById("modalStudentTitle").textContent = "Update Student";
  document.getElementById("formMasv").value = student.masv;
  document.getElementById("formMasv").disabled = true;
  document.getElementById("formHoten").value = student.hoten || "";
  document.getElementById("formNgaysinh").value = formatDate(student.ngaysinh) === "-" ? "" : formatDate(student.ngaysinh);
  document.getElementById("formDiachi").value = student.diachi || "";
  document.getElementById("formMalop").value = selectedClassId;
  document.getElementById("formMalop").disabled = true;
  document.getElementById("formTendn").value = student.tendn || "";
  document.getElementById("formMatkhau").value = "";
  document.getElementById("pwdNote").textContent = "Leave blank to keep the current password";
  openModal("studentModal");
}

async function deleteStudent(encodedMasv, encodedHoten) {
  const masv = decodeURIComponent(encodedMasv);
  const hoten = decodeURIComponent(encodedHoten);
  if (!confirmAction(`Are you sure you want to delete student "${hoten}" (${masv})?\nAll grades for this student will also be removed.`)) return;

  showLoading();
  try {
    const response = await api.delete(
      `/api/classes/${encodeURIComponent(selectedClassId)}/students/${encodeURIComponent(masv)}`,
    );
    if (response && response.success) {
      showToast(response.message || "Student deleted successfully.", "success");
      await loadStudents();
    } else {
      showToast(response?.message || "Unable to delete the student.", "error");
    }
  } catch {
    showToast("Unable to connect to the server.", "error");
  } finally {
    hideLoading();
  }
}

function validateStudentForm() {
  clearFieldErrors("studentModal");

  const studentIdField = document.getElementById("formMasv");
  const fullNameField = document.getElementById("formHoten");
  const birthDateField = document.getElementById("formNgaysinh");
  const usernameField = document.getElementById("formTendn");
  const passwordField = document.getElementById("formMatkhau");

  const payload = {
    masv: studentIdField.value.trim().toUpperCase(),
    hoten: fullNameField.value.trim(),
    ngaysinh: birthDateField.value || null,
    diachi: document.getElementById("formDiachi").value.trim() || null,
    malop: selectedClassId,
    tendn: usernameField.value.trim() || null,
    passwordPlain: passwordField.value || null,
  };

  let hasError = false;

  if (!payload.masv) {
    setFieldError(studentIdField, "Student ID is required.");
    hasError = true;
  } else if (!STUDENT_CODE_PATTERN.test(payload.masv)) {
    setFieldError(studentIdField, "Student ID may contain only letters, numbers, hyphens, and underscores.");
    hasError = true;
  }

  if (!payload.hoten) {
    setFieldError(fullNameField, "Full name is required.");
    hasError = true;
  }

  if (payload.tendn && /\s/.test(payload.tendn)) {
    setFieldError(usernameField, "Username must not contain spaces.");
    hasError = true;
  }

  if (!editingStudentId && !payload.passwordPlain) {
    setFieldError(passwordField, "Password is required when creating a new student.");
    hasError = true;
  } else if (payload.passwordPlain && payload.passwordPlain.length < 12) {
    setFieldError(passwordField, "Password must be at least 12 characters long.");
    hasError = true;
  }

  if (payload.ngaysinh) {
    const today = new Date().toISOString().slice(0, 10);
    if (payload.ngaysinh > today) {
      setFieldError(birthDateField, "Date of birth must not be in the future.");
      hasError = true;
    }
  }

  if (hasError) {
    const firstInvalid = document.querySelector("#studentModal .input-invalid");
    if (firstInvalid) firstInvalid.focus();
    return null;
  }

  return payload;
}

function clearStudentForm() {
  document.getElementById("formMasv").value = "";
  document.getElementById("formHoten").value = "";
  document.getElementById("formNgaysinh").value = "";
  document.getElementById("formDiachi").value = "";
  document.getElementById("formTendn").value = "";
  document.getElementById("formMatkhau").value = "";
}

function wireModal() {
  document.getElementById("formStudentAction").addEventListener("click", async () => {
    const payload = validateStudentForm();
    if (!payload) return;

    showLoading();
    try {
      const requestBody = {
        ...payload,
        password: payload.passwordPlain || null,
      };
      delete requestBody.passwordPlain;

      const response = !editingStudentId
        ? await api.post(`/api/classes/${encodeURIComponent(selectedClassId)}/students`, requestBody)
        : await api.put(
            `/api/classes/${encodeURIComponent(selectedClassId)}/students/${encodeURIComponent(editingStudentId)}`,
            requestBody,
          );

      if (response && response.success) {
        closeModal("studentModal");
        showToast(response.message || "Operation completed successfully.", "success");
        await loadStudents();
      } else {
        showModalError("studentModal", response?.message || "Operation failed.");
      }
    } catch {
      showModalError("studentModal", "Unable to connect to the server.");
    } finally {
      hideLoading();
    }
  });

  document.getElementById("studentModal").addEventListener("click", (event) => {
    if (event.target === event.currentTarget) closeModal("studentModal");
  });
}

// Values come from data-* attributes (HTML-escaped), never from inline JavaScript strings.
registerActions({
  openAddModal,
  goGrades: (d) => goGrades(encodeURIComponent(d.masv), encodeURIComponent(d.hoten)),
  editStudent: (d) => editStudent(d.student),
  deleteStudent: (d) => deleteStudent(encodeURIComponent(d.masv), encodeURIComponent(d.hoten)),
});
