let selectedStudentId = "";
let selectedStudentName = "";
let selectedGradeClassId = "";
let selectedGradeClassName = "";
let courses = [];
let isEditMode = false;

function normalizeCode(value) {
  return String(value || "").trim().toUpperCase();
}

// Bind the ciphertext to its logical row so copied ciphertext cannot be displayed on a different row.
function buildEncryptedGradePayload(employee, payload) {
  return JSON.stringify({
    masv: normalizeCode(payload.masv),
    mahp: normalizeCode(payload.mahp),
    manv: normalizeCode(employee?.manv),
    diemthi: String(payload.rawScore).trim(),
  });
}

function decodeVerifiedGradePayload(employee, grade, plaintext) {
  try {
    const payload = JSON.parse(plaintext);
    const matchesContext =
      normalizeCode(payload?.masv) === normalizeCode(grade?.masv) &&
      normalizeCode(payload?.mahp) === normalizeCode(grade?.mahp) &&
      normalizeCode(payload?.manv) === normalizeCode(employee?.manv) &&
      String(payload?.diemthi || "").trim() !== "";

    if (!matchesContext) {
      return { status: "integrity_failed" };
    }

    return { status: "ok", score: String(payload.diemthi).trim() };
  } catch {
    return { status: "integrity_failed" };
  }
}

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
      let scoreCell = '<span class="badge badge-encrypt">Encrypted - private key unavailable</span>';
      if (decrypted) {
        const verified = decodeVerifiedGradePayload(employee, grade, decrypted);
        scoreCell =
          verified.status === "ok"
            ? `<span class="badge badge-success">${escapeHtml(verified.score)}</span>`
            : '<span class="badge badge-encrypt">Integrity check failed</span>';
      }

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
    "The exam score and its context (student ID, course ID, employee ID) will be encrypted in this browser before submission.";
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

      const publicKeyState = await CryptoLab4.inspectEmployeePublicKey(employee.pubkey);
      if (!publicKeyState.valid) {
        showModalError("gradeModal", publicKeyState.message);
        return;
      }

      showLoading();
      try {
        const plaintextPayload = buildEncryptedGradePayload(employee, payload);
        const encrypted = await CryptoLab4.encryptTextWithPublicKeyPem(employee.pubkey, plaintextPayload);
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
