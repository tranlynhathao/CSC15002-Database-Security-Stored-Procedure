let selectedStudentId = "";
let selectedStudentName = "";
let selectedGradeClassId = "";
let selectedGradeClassName = "";
let courses = [];
let isEditMode = false;

window.addEventListener("DOMContentLoaded", async () => {
  selectedStudentId = sessionStorage.getItem("selectedMasv") || "";
  selectedStudentName = sessionStorage.getItem("selectedHoten") || "";
  selectedGradeClassId = sessionStorage.getItem("selectedMalop") || "";
  selectedGradeClassName = sessionStorage.getItem("selectedTenlop") || "";

  if (!selectedStudentId) {
    window.location.href = "/students.html";
    return;
  }

  await requireAuth();
  renderStudentHeader();
  await Promise.all([loadCourses(), loadGrades()]);
  wireModal();
});

function renderStudentHeader() {
  const title = document.getElementById("studentHeader");
  const breadcrumb = document.getElementById("breadcrumb");
  if (title)
    title.textContent = `Enter grades for ${selectedStudentName} (${selectedStudentId})`;
  if (breadcrumb)
    breadcrumb.textContent = `Class Management > ${selectedGradeClassName} > Grade Entry`;
}

async function loadCourses() {
  try {
    const response = await api.get("/api/courses");
    if (response && response.success) {
      courses = response.data || [];
      populateCourseSelect();
    } else {
      showToast(response?.message || "Unable to load the course list.", "warn");
    }
  } catch {
    showToast("Unable to load the course list.", "warn");
  }
}

function populateCourseSelect() {
  const select = document.getElementById("formMahp");
  if (!select) return;

  select.innerHTML =
    '<option value="">- Select a course -</option>' +
    courses
      .map(
        (course) =>
          `<option value="${escapeHtml(course.mahp)}">${escapeHtml(course.tenhp)} (${escapeHtml(course.mahp)}) - ${course.sotc} credits</option>`,
      )
      .join("");
}

async function loadGrades() {
  showLoading();
  try {
    const response = await api.get(
      `/api/grades?masv=${encodeURIComponent(selectedStudentId)}`,
    );
    if (response && response.success) {
      await renderGrades(response.data || []);
    } else {
      showToast(
        response?.message || "Unable to load the grade table.",
        "error",
      );
    }
  } catch {
    showToast("Unable to connect to the server.", "error");
  } finally {
    hideLoading();
  }
}

async function renderGrades(grades) {
  const tableBody = document.getElementById("gradeTableBody");
  if (!tableBody) return;

  if (!grades.length) {
    tableBody.innerHTML = `
      <tr><td colspan="4">
        <div class="empty-state">
          <div class="icon">GR</div>
          <p>No grades have been entered for this student yet.</p>
        </div>
      </td></tr>`;
    return;
  }

  const employee = getCurrentEmployee();
  const rows = await Promise.all(
    grades.map(async (grade) => {
      const decrypted = await CryptoLab4.tryDecryptForEmployee(
        employee?.manv,
        employee?.pubkey,
        grade.diemthiEncrypted,
      );
      const scoreCell = decrypted
        ? `<span class="badge badge-success">${escapeHtml(decrypted)}</span>`
        : '<span class="badge badge-encrypt">Encrypted - private key unavailable</span>';

      return `
        <tr>
          <td><span class="badge badge-primary">${escapeHtml(grade.mahp)}</span></td>
          <td>${escapeHtml(grade.tenhp)}</td>
          <td>${scoreCell}</td>
          <td class="text-right">
            <button class="btn btn-sm btn-secondary" data-mahp="${escapeHtml(grade.mahp)}" onclick="prepareEditGrade(this.dataset.mahp)">
              Edit
            </button>
          </td>
        </tr>
      `;
    }),
  );

  tableBody.innerHTML = rows.join("");
}

window.prepareEditGrade = function (mahp) {
  isEditMode = true;
  clearFieldErrors("gradeModal");

  document.querySelector(".modal-title").textContent = "Edit Exam Grade";
  document.getElementById("formGradeAction").textContent = "Update and Save";

  const select = document.getElementById("formMahp");
  select.value = mahp;
  select.disabled = true;

  document.getElementById("formDiemthi").value = "";
  document.getElementById("editGradeId").value = mahp;
  openModal("gradeModal");
};

function openGradeModal() {
  isEditMode = false;
  clearFieldErrors("gradeModal");
  document.querySelector(".modal-title").textContent = "Enter Exam Grade";
  document.getElementById("formGradeAction").textContent = "Encrypt and Save";
  const select = document.getElementById("formMahp");
  select.value = "";
  select.disabled = false;
  document.getElementById("formDiemthi").value = "";
  const employee = getCurrentEmployee();
  document.getElementById("cryptoNote").textContent =
    `The exam score will be encrypted in this browser with the current employee public key before it is sent to SQL Server.${employee?.pubkey ? "" : ""}`;
  openModal("gradeModal");
  document.getElementById("formMahp").focus();
}

function validateGradeForm() {
  clearFieldErrors("gradeModal");

  const courseField = document.getElementById("formMahp");
  const scoreField = document.getElementById("formDiemthi");
  const mahp = courseField.value.trim();
  const rawScore = scoreField.value.trim();
  let hasError = false;

  if (!mahp) {
    setFieldError(courseField, "Please select a course.");
    hasError = true;
  }

  if (!rawScore) {
    setFieldError(scoreField, "Exam score is required.");
    hasError = true;
  } else if (!/^\d{1,2}(\.\d{1,2})?$/.test(rawScore)) {
    setFieldError(scoreField, "Exam score supports at most 2 decimal places.");
    hasError = true;
  } else {
    const numericScore = Number(rawScore);
    if (Number.isNaN(numericScore) || numericScore < 0 || numericScore > 10) {
      setFieldError(scoreField, "Exam score must be between 0 and 10.");
      hasError = true;
    }
  }

  if (hasError) {
    const firstInvalid = document.querySelector("#gradeModal .input-invalid");
    if (firstInvalid) firstInvalid.focus();
    return null;
  }

  return { masv: selectedStudentId, mahp, rawScore };
}

function wireModal() {
  document
    .getElementById("formGradeAction")
    .addEventListener("click", async () => {
      const payload = validateGradeForm();
      if (!payload) return;

      const employee = getCurrentEmployee();
      if (!employee?.pubkey) {
        showModalError("gradeModal", "The current employee does not have a stored public key.");
        return;
      }

      showLoading();
      try {
        const encrypted = await CryptoLab4.encryptTextWithPublicKeyPem(employee.pubkey, payload.rawScore);
        const method = isEditMode ? "put" : "post";
        const response = await api[method]("/api/grades", {
          masv: payload.masv,
          mahp: payload.mahp,
          diemthiEncrypted: encrypted,
        });
        if (response && response.success) {
          closeModal("gradeModal");
          showToast(response.message || "Grade saved successfully.", "success");
          await loadGrades();
        } else {
          showModalError("gradeModal", response?.message || "Unable to save the grade.");
        }
      } catch (error) {
        showModalError("gradeModal", error?.message || "Unable to encrypt and save the grade.");
      } finally {
        hideLoading();
      }
    });

  document.getElementById("gradeModal").addEventListener("click", (event) => {
    if (event.target === event.currentTarget) closeModal("gradeModal");
  });
}

window.openGradeModal = openGradeModal;
