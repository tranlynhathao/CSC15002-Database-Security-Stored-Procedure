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
  if (manvElement) manvElement.textContent = `MANV: ${employee.manv} · ${employee.role}`;
  if (emailElement) emailElement.textContent = employee.email || "";

  // Presentation only: the server enforces these permissions on every request.
  document.querySelectorAll("[data-requires-role]").forEach((element) => {
    element.hidden = element.dataset.requiresRole !== employee.role;
  });
}

async function logout() {
  try {
    await window.DbsecCrypto?.forgetAll?.();
    await api.post("/api/auth/logout");
  } finally {
    window.location.href = "/login.html";
  }
}

registerActions({ logout });

window.requireAuth = requireAuth;
window.getCurrentEmployee = getCurrentEmployee;
window.logout = logout;
