const API_BASE = "";

async function request(url, options = {}) {
  const headers = {
    Accept: "application/json",
    ...(options.headers || {}),
  };

  if (options.body != null && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }

  const response = await fetch(API_BASE + url, {
    credentials: "same-origin",
    ...options,
    headers,
  });

  if (response.status === 401) {
    if (!window.location.pathname.endsWith("/login.html")) {
      window.location.href = "/login.html";
    }
    return { success: false, data: null, message: "The current session has expired. Please sign in again." };
  }

  if (response.status === 204) {
    return { success: true, data: null, message: null };
  }

  let body;
  try {
    body = await response.json();
  } catch {
    throw new Error("Invalid server response.");
  }

  return body;
}

const api = {
  get: (url) => request(url, { method: "GET" }),
  post: (url, data) => request(url, { method: "POST", body: JSON.stringify(data) }),
  put: (url, data) => request(url, { method: "PUT", body: JSON.stringify(data) }),
  delete: (url) => request(url, { method: "DELETE" }),
};

let toastContainer = null;

function getToastContainer() {
  if (!toastContainer) {
    toastContainer = document.createElement("div");
    toastContainer.className = "toast-container";
    document.body.appendChild(toastContainer);
  }
  return toastContainer;
}

function showToast(message, type = "info", duration = 3000) {
  const container = getToastContainer();
  const toast = document.createElement("div");
  toast.className = `toast toast-${type}`;
  const icon = { success: "OK", error: "ERR", info: "INFO", warn: "WARN" }[type] || "INFO";

  toast.innerHTML = `
    <div class="toast-icon">${icon}</div>
    <div class="toast-message">${message}</div>
  `;

  container.appendChild(toast);
  requestAnimationFrame(() => toast.classList.add("show"));

  setTimeout(() => {
    toast.classList.remove("show");
    setTimeout(() => toast.remove(), 200);
  }, duration);
}

function ensureLoadingOverlay() {
  let overlay = document.getElementById("_loadingOverlay");
  if (!overlay) {
    overlay = document.createElement("div");
    overlay.id = "_loadingOverlay";
    overlay.className = "loading-overlay";
    overlay.innerHTML = '<div class="loading-box"><span class="spinner"></span><span>Loading...</span></div>';
    document.body.appendChild(overlay);
  }
  return overlay;
}

function showLoading() {
  ensureLoadingOverlay().classList.add("active");
}

function hideLoading() {
  const overlay = document.getElementById("_loadingOverlay");
  if (overlay) overlay.classList.remove("active");
}

function openModal(id) {
  const element = document.getElementById(id);
  if (!element) return;
  clearFieldErrors(element);
  element.classList.add("open");
}

function closeModal(id) {
  const element = document.getElementById(id);
  if (!element) return;
  element.classList.remove("open");
  clearFieldErrors(element);
  element.querySelectorAll(".modal-error").forEach((node) => node.remove());
}

function showModalError(modalId, message) {
  const modal = document.getElementById(modalId);
  if (!modal) return;

  let alert = modal.querySelector(".modal-error");
  if (!alert) {
    alert = document.createElement("div");
    alert.className = "alert alert-error modal-error";
    modal.querySelector(".modal-body").prepend(alert);
  }

  alert.textContent = message;
  alert.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function confirmAction(message) {
  return window.confirm(message);
}

function formatDate(value) {
  if (!value) return "-";
  return String(value).substring(0, 10);
}

function escapeHtml(value) {
  if (value == null) return "";
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function resolveElement(target) {
  if (!target) return null;
  return typeof target === "string" ? document.getElementById(target) : target;
}

function clearFieldErrors(target = document) {
  const container = resolveElement(target) || document;
  container.querySelectorAll(".input-invalid").forEach((field) => field.classList.remove("input-invalid"));
  container.querySelectorAll(".field-error-message").forEach((error) => {
    error.classList.remove("active");
    error.textContent = "";
  });
}

function setFieldError(target, message) {
  const field = resolveElement(target);
  if (!field) return;

  field.classList.add("input-invalid");
  let error = field.parentElement.querySelector(`.field-error-message[data-for="${field.id}"]`);
  if (!error) {
    error = document.createElement("div");
    error.className = "field-error-message";
    error.dataset.for = field.id;
    field.insertAdjacentElement("afterend", error);
  }

  error.textContent = message;
  error.classList.add("active");
}

window.api = api;
window.showToast = showToast;
window.showLoading = showLoading;
window.hideLoading = hideLoading;
window.openModal = openModal;
window.closeModal = closeModal;
window.showModalError = showModalError;
window.confirmAction = confirmAction;
window.formatDate = formatDate;
window.escapeHtml = escapeHtml;
window.clearFieldErrors = clearFieldErrors;
window.setFieldError = setFieldError;
