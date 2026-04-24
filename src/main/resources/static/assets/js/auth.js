let currentEmployee = null;

async function requireAuth() {
  try {
    const response = await api.get("/api/auth/me");
    if (!response || !response.success) {
      window.location.href = "/login.html";
      return null;
    }

    currentEmployee = response.data;
    renderUserInfo(currentEmployee);
    return currentEmployee;
  } catch {
    window.location.href = "/login.html";
    return null;
  }
}

function getCurrentEmployee() {
  return currentEmployee;
}

function renderUserInfo(employee) {
  const nameElement = document.getElementById("sidebarName");
  const manvElement = document.getElementById("sidebarManv");
  const emailElement = document.getElementById("sidebarEmail");

  if (nameElement) nameElement.textContent = employee.hoten || employee.manv;
  if (manvElement) manvElement.textContent = `MANV: ${employee.manv}`;
  if (emailElement) emailElement.textContent = employee.email || "";
}

async function logout() {
  try {
    if (window.CryptoLab4?.clearAllPrivateKeys) {
      window.CryptoLab4.clearAllPrivateKeys();
    }
    await api.post("/api/auth/logout");
  } finally {
    window.location.href = "/login.html";
  }
}

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll('[data-action="logout"]').forEach((button) => {
    button.addEventListener("click", logout);
  });
});

window.requireAuth = requireAuth;
window.getCurrentEmployee = getCurrentEmployee;
window.logout = logout;
