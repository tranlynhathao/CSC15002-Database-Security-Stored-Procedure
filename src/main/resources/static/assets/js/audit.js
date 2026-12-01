const OUTCOME_BADGE = { SUCCESS: "badge-success", DENIED: "badge-warn", FAILURE: "badge-danger" };

async function reloadAudit() {
  const body = document.getElementById("auditTableBody");
  const response = await api.get("/api/audit?top=100");
  if (!response?.success) {
    showToast(response?.message || "Unable to load the audit log.", "error");
    return;
  }
  body.innerHTML = response.data
    .map(
      (event) => `
      <tr>
        <td>${escapeHtml(event.id)}</td>
        <td class="u-text-12">${escapeHtml(String(event.eventTime).replace("T", " ").slice(0, 19))}</td>
        <td>${escapeHtml(event.actor || "-")}</td>
        <td><code>${escapeHtml(event.action)}</code></td>
        <td>${escapeHtml(event.targetType || "")} ${escapeHtml(event.targetId || "")}</td>
        <td><span class="badge ${OUTCOME_BADGE[event.outcome] || "badge-neutral"}">${escapeHtml(event.outcome)}</span></td>
        <td class="u-text-12 mono">${escapeHtml(event.detail || "")}</td>
        <td class="u-text-12 mono">${escapeHtml((event.requestId || "").slice(0, 8))}</td>
      </tr>`,
    )
    .join("");
}

registerActions({ reloadAudit });

document.addEventListener("DOMContentLoaded", async () => {
  const me = await requireAuth();
  if (!me) return;
  if (me.role !== "ADMIN") {
    window.location.href = "/dashboard.html";
    return;
  }
  await reloadAudit();
});
