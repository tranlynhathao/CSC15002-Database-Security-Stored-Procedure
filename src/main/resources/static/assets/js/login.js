document.addEventListener("DOMContentLoaded", async () => {
  // Visiting the page also lets the server set the CSRF cookie that the sign-in request needs.
  try {
    const response = await api.get("/api/auth/me");
    if (response?.success) {
      window.location.href = "/dashboard.html";
      return;
    }
  } catch {
    // Not signed in.
  }

  const form = document.getElementById("loginForm");
  const errorBox = document.getElementById("loginError");
  const button = document.getElementById("loginBtn");

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    errorBox.hidden = true;
    clearFieldErrors(form);

    const tendnInput = document.getElementById("tendn");
    const passwordInput = document.getElementById("password");
    const tendn = tendnInput.value.trim();
    const password = passwordInput.value;
    if (!tendn || !password) {
      if (!tendn) setFieldError(tendnInput, "Username is required.");
      if (!password) setFieldError(passwordInput, "Password is required.");
      return;
    }

    button.disabled = true;
    button.textContent = "Signing in...";
    try {
      // Sent over HTTPS; the server verifies it against an Argon2id hash.
      const response = await api.post("/api/auth/login", { tendn, password });
      if (response?.success) {
        window.location.href = "/dashboard.html";
        return;
      }
      errorBox.textContent = response?.message || "Invalid username or password.";
      errorBox.hidden = false;
    } catch {
      errorBox.textContent = "Unable to connect to the server.";
      errorBox.hidden = false;
    } finally {
      passwordInput.value = "";
      button.disabled = false;
      button.textContent = "Sign in";
    }
  });
});
