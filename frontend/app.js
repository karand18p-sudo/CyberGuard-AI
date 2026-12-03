
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);

  const state = {
    investigationId: null,
    pollTimer: null,
    isSubmitting: false,
    history: []
  };

  const API = "/api/investigations";
  const POLL_MS = 2000;

  function orgId() {
    const value = Number($("orgId").value);

    if (!Number.isInteger(value) || value < 1) {
      throw new Error(
        "Enter a valid Organization ID (a positive whole number)."
      );
    }

    return value;
  }

  function headers(json = false) {
    const result = { "X-Org-ID": String(orgId()) };

    if (json) {
      result["Content-Type"] = "application/json";
    }

    return result;
  }

  async function api(path, options = {}) {
   let response;

try {
  response = await fetch(path, options);
} catch {
  throw new Error(
    "Cannot connect to the CyberGuard AI server. Please check that the backend is running and try again."
  );
}
    let payload;

    try {
      payload = await response.json();
    } catch {
      payload = {};
    }

    if (!response.ok) {
      const detail = payload.detail;

      const message = Array.isArray(detail)
        ? detail.map((item) => item.msg || JSON.stringify(item)).join("; ")
        : (
            typeof detail === "string"
              ? detail
              : `Request failed (${response.status}).`
          );

      throw new Error(message);
    }

    return payload;
  }

  function showMessage(message, type = "error") {
    const box = $("formMessage");

    box.textContent = message;
    box.className = `message ${type}`;
  }

  function clearMessage() {
    $("formMessage").textContent = "";
    $("formMessage").className = "message hidden";
  }

  function setSubmitting(formId, busy) {
    const button = $(formId).querySelector("button[type='submit']");

    button.disabled = busy;

    button.querySelector("span").textContent = busy
      ? "Submitting..."
      : (
          formId === "urlForm"
            ? "Start URL analysis"
            : "Start email analysis"
        );
  }

  function setStatus(status) {
    const pill = $("statusPill");

    const normalized = String(status || "unknown").toLowerCase();

    pill.textContent = normalized.replaceAll("_", " ").toUpperCase();

    pill.className = `status-pill ${
      ["queued", "running"].includes(normalized)
        ? "running"
        : normalized
    }`;
  }

  function showResults() {
    $("emptyState").classList.add("hidden");
    $("resultContent").classList.remove("hidden");
  }

  function setText(id, value, fallback = "—") {
    $(id).textContent =
      value === null || value === undefined || value === ""
        ? fallback
        : String(value);
  }

  function node(tag, className, text) {
    const element = document.createElement(tag);

    if (className) {
      element.className = className;
    }

    if (text !== undefined) {
      element.textContent = String(text);
    }

    return element;
  }

  // -------------------------------
  // INVESTIGATION HISTORY
  // -------------------------------

  function formatDate(value) {
  if (!value) return "Date unavailable";

  // Backend stores timezone-naive timestamps in UTC.
  const timestamp = /Z$|[+-]\d{2}:\d{2}$/.test(value)
    ? value
    : `${value}Z`;

  const date = new Date(timestamp);

  if (Number.isNaN(date.getTime())) {
    return "Date unavailable";
  }

  return date.toLocaleString("en-IN", {
    timeZone: "Asia/Kolkata",
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: true
  });
}

  function renderHistory(investigations) {
    const list = $("historyList");

    list.replaceChildren();

    if (!investigations || investigations.length === 0) {
      list.append(
        node("p", "muted", "No saved investigations found.")
      );
      return;
    }

    investigations.forEach((item) => {
      const card = node("button", "history-item");

      card.type = "button";
      card.addEventListener("click", () => {
        openHistoryItem(item.id);
      });

      const top = node("div", "history-item-top");

      const title = node(
        "strong",
        "history-title",
        item.title || `Investigation #${item.id}`
      );

      const risk = String(item.risk_level || "pending").toLowerCase();

     const riskBadge = node(
  "span",
  `history-risk ${risk}`,
  risk.toUpperCase()
);

const titleGroup = node("div", "history-title-group");
titleGroup.append(title);

if (item.is_demo) {
  const demoBadge = node(
    "span",
    "history-demo-badge",
    "DEMO"
  );

  titleGroup.append(demoBadge);
}

top.append(titleGroup, riskBadge);

      const details = node("div", "history-details");

      details.append(
        node(
          "span",
          "",
          `${String(item.investigation_type || "unknown").toUpperCase()} · #${item.id}`
        ),
        node(
          "span",
          "",
          `Score: ${item.risk_score ?? "—"}/100`
        ),
        node(
          "span",
          "",
          String(item.status || "unknown").toUpperCase()
        )
      );

      const date = node(
        "p",
        "history-date",
        formatDate(item.created_at)
      );

      card.append(top, details, date);

      list.append(card);
    });
  }

  async function loadHistory() {
    const list = $("historyList");
    const message = $("historyMessage");

    if (message) {
      message.textContent = "Loading investigation history...";
    }

    if (list) {
      list.replaceChildren(
        node("p", "muted", "Loading saved investigations...")
      );
    }

    try {
      const result = await api(
        `${API}?limit=50&offset=0`,
        { headers: headers() }
      );

      state.history = result.investigations || [];

      renderHistory(state.history);

      if (message) {
        message.textContent =
          `${result.total_count ?? state.history.length} saved investigations`;
      }
    } catch (error) {
      if (message) {
        message.textContent = `Could not load history: ${error.message}`;
      }

      if (list) {
        list.replaceChildren(
          node("p", "muted", error.message)
        );
      }
    }
  }

  async function openHistoryItem(id) {
    stopPolling();

    state.investigationId = id;

    showResults();

    setStatus("loading");

    setText("investigationTitle", `Loading investigation #${id}...`);
    setText("investigationType", "INVESTIGATION");
    setText("investigationSummary", "Retrieving saved investigation details...");
    setText("riskScore", "—");
    setText("riskLevel", "LOADING");
    setText("confidenceText", "Confidence: —");
    setText("investigationIdText", `Investigation ID: ${id}`);

    $("timelineList").replaceChildren(
      node("p", "muted", "Loading agent timeline...")
    );

    $("evidenceList").replaceChildren(
      node("p", "muted", "Loading evidence...")
    );

    $("results").scrollIntoView({
      behavior: "smooth",
      block: "start"
    });

    try {
      await refreshInvestigation();

      const current = state.history.find(
        (item) => item.id === id
      );

      const status = String(
        current?.status || ""
      ).toLowerCase();

      if (!["completed", "failed"].includes(status)) {
        startPolling();
      }
    } catch (error) {
      showToast(
        `Could not open investigation: ${error.message}`
      );
    }
  }

  if ($("refreshHistory")) {
    $("refreshHistory").addEventListener("click", loadHistory);
  }



  // -------------------------------
  // SECURITY DASHBOARD
  // -------------------------------

  async function loadDashboard() {
    const message = $("dashboardMessage");

    if (message) {
      message.textContent = "Loading security dashboard...";
    }

    try {
      const data = await api(
        "/api/dashboard/summary",
        { headers: headers() }
      );

      const investigations = data.investigations || {};
      const risks = data.risk_distribution || {};
      const statuses = data.status_distribution || {};
      const evidence = data.evidence || {};

      setText("dashTotal", investigations.total, "0");
      setText("dashHigh", risks.high, "0");
      setText("dashEmails", investigations.email, "0");
      setText("dashEvidence", evidence.total, "0");

      renderDashboardDistribution(
        "riskDistribution",
        [
          { label: "High risk", value: risks.high, className: "high" },
          { label: "Medium risk", value: risks.medium, className: "medium" },
          { label: "Low risk", value: risks.low, className: "low" },
          {
            label: "Unclassified",
            value: risks.unclassified,
            className: "unclassified"
          }
        ]
      );

      renderDashboardDistribution(
        "statusDistribution",
        [
          { label: "Queued", value: statuses.queued, className: "queued" },
          { label: "Running", value: statuses.running, className: "running" },
          {
            label: "Completed",
            value: statuses.completed,
            className: "completed"
          },
          { label: "Failed", value: statuses.failed, className: "failed" }
        ]
      );

      renderDashboardActivity(
        data.recent_investigations || [],
        data.recent_activity || []
      );

            await loadRecommendations();

      if (message) {
        message.textContent =
          `Dashboard updated for Organization #${data.organization_id}.`;
      }

    } catch (error) {
      if (message) {
        message.textContent =
          `Could not load dashboard: ${error.message}`;
      }
    }
  }

  function renderDashboardDistribution(containerId, items) {
    const container = $(containerId);

    if (!container) return;

    container.replaceChildren();

    const total = items.reduce(
      (sum, item) => sum + (Number(item.value) || 0),
      0
    );

    if (total === 0) {
      container.append(
        node("p", "muted", "No dashboard records available yet.")
      );
      return;
    }

    items.forEach((item) => {
      const value = Number(item.value) || 0;
      const percentage = (value / total) * 100;

      const row = node("div", "dashboard-stat");

      const heading = node("div", "dashboard-stat-heading");

      heading.append(
        node("span", "", item.label),
        node("strong", "", value)
      );

      const track = node("div", "dashboard-progress");

      track.setAttribute(
        "role",
        "progressbar"
      );

      track.setAttribute(
        "aria-label",
        item.label
      );

      track.setAttribute("aria-valuemin", "0");
      track.setAttribute("aria-valuemax", "100");
      track.setAttribute(
        "aria-valuenow",
        String(Math.round(percentage))
      );

      const fill = node(
        "div",
        `dashboard-progress-fill ${item.className}`
      );

      fill.style.width = `${percentage}%`;

      track.append(fill);

      row.append(heading, track);

      container.append(row);
    });
  }

  function renderDashboardActivity(investigations, activities) {
    const container = $("dashboardActivity");

    if (!container) return;

    container.replaceChildren();

    if (!investigations.length && !activities.length) {
      container.append(
        node("p", "muted", "No recent security activity found.")
      );
      return;
    }

    if (investigations.length) {
      container.append(
        node("h4", "dashboard-subheading", "Recent investigations")
      );

      investigations.forEach((item) => {
        const row = node("div", "dashboard-activity-item");

        const details = node("div", "dashboard-activity-details");

        details.append(
          node(
            "strong",
            "",
            item.title || `Investigation #${item.id}`
          ),
          node(
            "small",
            "",
            `${String(item.investigation_type || "unknown").toUpperCase()} · #${item.id} · ${formatDate(item.created_at)}`
          )
        );

        const risk = String(
          item.risk_level || "pending"
        ).toLowerCase();

        row.append(
          details,
          node("span", `history-risk ${risk}`, risk.toUpperCase())
        );

        container.append(row);
      });
    }

    if (activities.length) {
      container.append(
        node("h4", "dashboard-subheading", "Recent agent activity")
      );

      activities.forEach((item) => {
        const row = node("div", "dashboard-activity-item");

        const details = node("div", "dashboard-activity-details");

        details.append(
          node(
            "strong",
            "",
            String(item.agent_name || "Agent").replaceAll("_", " ")
          ),
          node(
            "small",
            "",
            `${item.investigation_title || `Investigation #${item.investigation_id}`} · ${formatDate(item.created_at)}`
          )
        );

        const status = String(
          item.status || "unknown"
        ).toLowerCase();

        row.append(
          details,
          node("span", `mini-status ${status}`, status.toUpperCase())
        );

        container.append(row);
      });
    }
  }


  // -------------------------------
  // SECURITY RECOMMENDATIONS
  // -------------------------------

  async function loadRecommendations() {
    const message = $("recommendationMessage");
    const container = $("recommendationsList");

    if (!message || !container) return;

    message.textContent = "Loading recommendations...";

    try {
      const recommendations = await api(
        "/api/dashboard/recommendations",
        { headers: headers() }
      );

      renderRecommendations(recommendations);

      message.textContent =
        `${recommendations.length} recommendation(s) found.`;

    } catch (error) {
      message.textContent =
        `Could not load recommendations: ${error.message}`;
    }
  }

  function renderRecommendations(recommendations) {
    const container = $("recommendationsList");

    if (!container) return;

    container.replaceChildren();

    if (!recommendations.length) {
      container.append(
        node("p", "muted", "No security recommendations available.")
      );
      return;
    }

    recommendations.forEach((item) => {
      const row = node("div", "recommendation-item");

      const details = node("div", "recommendation-details");

      const title = node(
        "strong",
        "",
        item.title || `Recommendation #${item.id}`
      );

      const description = node(
        "p",
        "recommendation-description",
        item.description || "No description available."
      );

      const metadata = node(
        "small",
        "",
        `Investigation #${item.investigation_id} · Priority: ${String(item.priority || "medium").toUpperCase()}`
      );

      details.append(title, description, metadata);

      const status = String(item.status || "unknown").toLowerCase();

      const statusLabel = node(
        "span",
        `recommendation-status ${status}`,
        status.toUpperCase()
      );

      row.append(details, statusLabel);

      if (status === "pending") {
        const actions = node("div", "recommendation-actions");

        const approveButton = node(
          "button",
          "recommendation-button approve-button",
          "Approve"
        );

        approveButton.type = "button";

        approveButton.addEventListener("click", () => {
          decideRecommendation(item.id, "approve", approveButton, actions);
        });

        const rejectButton = node(
          "button",
          "recommendation-button reject-button",
          "Reject"
        );

        rejectButton.type = "button";

        rejectButton.addEventListener("click", () => {
          decideRecommendation(item.id, "reject", rejectButton, actions);
        });

        actions.append(approveButton, rejectButton);
        row.append(actions);
      }

      container.append(row);
    });
  }

  async function decideRecommendation(id, decision, clickedButton, actions) {
    const message = $("recommendationMessage");

    const buttons = actions.querySelectorAll("button");

    buttons.forEach((button) => {
      button.disabled = true;
    });

    clickedButton.textContent =
      decision === "approve" ? "Approving..." : "Rejecting...";

    try {
      const result = await api(
        `/api/dashboard/recommendations/${id}/decision`,
        {
          method: "POST",
          headers: headers(true),
          body: JSON.stringify({ decision })
        }
      );

      message.textContent = result.message;

      showToast(result.message);

      await loadRecommendations();

    } catch (error) {
      message.textContent =
        `Decision failed: ${error.message}`;

      buttons.forEach((button) => {
        button.disabled = false;
      });

      clickedButton.textContent =
        decision === "approve" ? "Approve" : "Reject";
    }
  }


  if ($("refreshDashboard")) {
    $("refreshDashboard").addEventListener(
      "click",
      loadDashboard
    );
  }

  // -------------------------------
  // TIMELINE AND EVIDENCE
  // -------------------------------

  function renderTimeline(runs, calls) {
    const list = $("timelineList");

    list.replaceChildren();

    const items = [];

    (runs || []).forEach((run) => {
      items.push({
        name: run.agent_name || "Agent",
        status: run.status || "unknown",
        detail:
          run.output_summary ||
          run.error_message ||
          run.input_summary ||
          "Agent execution recorded.",
        time: run.completed_at || run.started_at
      });
    });

    (calls || []).forEach((call) => {
      items.push({
        name: call.tool_name || "Tool",
        status: call.status || "unknown",
        detail:
          call.output_summary ||
          call.error_message ||
          call.input_summary ||
          "Tool execution recorded.",
        time: call.created_at,
        duration: call.duration_ms
      });
    });

    if (!items.length) {
      list.append(
        node("p", "muted", "Waiting for agent activity...")
      );
      return;
    }

    items.forEach((item) => {
      const row = node("div", "timeline-item");

      row.append(
        node(
          "span",
          `timeline-marker ${item.status}`
        )
      );

      const copy = node("div", "timeline-copy");

      copy.append(
        node(
          "strong",
          "",
          item.name.replaceAll("_", " ")
        )
      );

      copy.append(node("p", "", item.detail));

      row.append(copy);

      const meta = node(
        "span",
        "mini-status",
        item.status
      );

      if (Number.isFinite(item.duration)) {
        meta.textContent += ` · ${item.duration}ms`;
      }

      row.append(meta);

      list.append(row);
    });
  }

  function renderEvidence(evidence) {
    const list = $("evidenceList");

    list.replaceChildren();

    $("evidenceCount").textContent = String(
      (evidence || []).length
    );

    if (!evidence || !evidence.length) {
      list.append(
        node("p", "muted", "No evidence has been recorded yet.")
      );
      return;
    }

    evidence.forEach((item) => {
      const row = node("div", "evidence-item");

      const top = node("div", "evidence-top");

      top.append(
        node(
          "span",
          "evidence-code",
          item.evidence_code || item.code || "Observation"
        )
      );

      top.append(
        node(
          "span",
          "evidence-agent",
          item.agent || item.tool || "Analyst"
        )
      );

      row.append(top);

      row.append(
        node(
          "p",
          "",
          item.observation || item.status || "Evidence recorded."
        )
      );

      list.append(row);
    });
  }

  // -------------------------------
  // INVESTIGATION DETAILS
  // -------------------------------

  async function refreshInvestigation() {
    if (!state.investigationId) return;

    const id = state.investigationId;

    const [timeline, detail] = await Promise.all([
      api(
        `${API}/${id}/timeline`,
        { headers: headers() }
      ),
      api(
        `${API}/${id}`,
        { headers: headers() }
      )
    ]);

    if (id !== state.investigationId) return;

    const investigation = detail.investigation || {};

    showResults();

    setStatus(timeline.status || investigation.status);

    setText(
      "investigationType",
      `${investigation.investigation_type || "—"} INVESTIGATION`
    );

    setText(
      "investigationTitle",
      investigation.title
    );

    setText(
      "investigationSummary",
      timeline.summary || investigation.summary,
      "Analysis is in progress. Results will appear here."
    );

    setText(
      "riskScore",
      timeline.risk_score ?? investigation.risk_score,
      "—"
    );

    const risk = String(
      timeline.risk_level ||
      investigation.risk_level ||
      "pending"
    ).toLowerCase();

    setText("riskLevel", risk.toUpperCase());

    $("riskLevel").className = `risk-level ${risk}`;

    const confidence =
      timeline.confidence ?? investigation.confidence;

    setText(
      "confidenceText",
      `Confidence: ${
        confidence === null || confidence === undefined
          ? "—"
          : `${confidence}%`
      }`
    );

    setText(
      "investigationIdText",
      `Investigation ID: ${id}`
    );

   const reportLink = $("reportLink");

if (reportLink) {
  reportLink.href = `${API}/${id}/report`;
  reportLink.hidden = false;

  reportLink.onclick = async (event) => {
    event.preventDefault();

    const reportWindow = window.open("about:blank", "_blank");

    if (!reportWindow) {
      showToast("Please allow pop-ups to open the report.");
      return;
    }

    try {
      const response = await fetch(reportLink.href, {
        headers: headers()
      });

      if (!response.ok) {
        throw new Error(`Report request failed: ${response.status}`);
      }

      const html = await response.text();

      reportWindow.document.open();
      reportWindow.document.write(html);
      reportWindow.document.close();

    } catch (error) {
      reportWindow.close();
      showToast(`Could not open report: ${error.message}`);
    }
  };
}
    renderTimeline(
      timeline.agent_runs,
      timeline.tool_calls
    );

    renderEvidence(detail.evidence || []);

    const status = String(
      timeline.status || investigation.status || ""
    ).toLowerCase();

    if (["completed", "failed"].includes(status)) {
      stopPolling();
    }
  }

  function stopPolling() {
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
    }

    state.pollTimer = null;

    $("refreshNote").textContent = "Auto-refresh stopped";
  }

  function startPolling() {
    stopPolling();

    $("refreshNote").textContent = "Auto-refresh · 2 sec";

    refreshInvestigation().catch((error) => {
      showToast(error.message);
    });

    state.pollTimer = setInterval(() => {
      refreshInvestigation().catch((error) => {
        stopPolling();

        showToast(
          `Could not refresh investigation: ${error.message}`
        );
      });
    }, POLL_MS);
  }

  // -------------------------------
  // NEW INVESTIGATIONS
  // -------------------------------

  async function submitInvestigation(type, data, formId) {
    clearMessage();

    if (state.isSubmitting) return;

    state.isSubmitting = true;

    setSubmitting(formId, true);

    try {
      const result = await api(`${API}/${type}`, {
        method: "POST",
        headers: headers(true),
        body: JSON.stringify(data)
      });

      const investigation = result.investigation || {};

      if (!investigation.id) {
        throw new Error(
          "The API response did not include an investigation ID."
        );
      }

      state.investigationId = investigation.id;

      showResults();

      setStatus(investigation.status || "queued");

      setText("investigationTitle", investigation.title);

      setText(
        "investigationType",
        `${type.toUpperCase()} INVESTIGATION`
      );

      setText(
        "investigationSummary",
        result.message || "Investigation queued. Waiting for agents..."
      );

      setText("riskScore", "—");
      setText("riskLevel", "PENDING");

      $("riskLevel").className = "risk-level";

      $("timelineList").replaceChildren(
        node(
          "p",
          "muted",
          "Investigation queued. Waiting for agent activity..."
        )
      );

      $("evidenceList").replaceChildren(
        node(
          "p",
          "muted",
          "Evidence will appear here as analysis completes."
        )
      );

      $("evidenceCount").textContent = "0";

      setText("confidenceText", "Confidence: —");

      setText(
        "investigationIdText",
        `Investigation ID: ${investigation.id}`
      );

      showMessage(
        `Investigation #${investigation.id} was queued successfully. Live updates are starting.`,
        "success"
      );

      $("results").scrollIntoView({
        behavior: "smooth",
        block: "start"
      });

      loadHistory();
      loadDashboard();

      startPolling();
    } catch (error) {
      showMessage(
        error.message || "Unable to start the investigation."
      );
    } finally {
      state.isSubmitting = false;

      setSubmitting(formId, false);
    }
  }

  // -------------------------------
  // FORM AND TAB EVENTS
  // -------------------------------

  function switchTab(type) {
    const urlActive = type === "url";

    $("urlTab").classList.toggle("active", urlActive);
    $("emailTab").classList.toggle("active", !urlActive);

    $("urlTab").setAttribute(
      "aria-selected",
      String(urlActive)
    );

    $("emailTab").setAttribute(
      "aria-selected",
      String(!urlActive)
    );

    $("urlForm").classList.toggle("hidden", !urlActive);
    $("emailForm").classList.toggle("hidden", urlActive);

    $("urlForm").setAttribute(
      "aria-hidden",
      String(!urlActive)
    );

    $("emailForm").setAttribute(
      "aria-hidden",
      String(urlActive)
    );

    clearMessage();
  }

  $("urlTab").addEventListener(
    "click",
    () => switchTab("url")
  );

  $("emailTab").addEventListener(
    "click",
    () => switchTab("email")
  );

  $("urlForm").addEventListener("submit", (event) => {
    event.preventDefault();

    const url = $("urlInput").value.trim();
    const title = $("urlTitle").value.trim();

    submitInvestigation(
      "url",
      {
        url,
        ...(title ? { title } : {})
      },
      "urlForm"
    );
  });

  $("emailForm").addEventListener("submit", (event) => {
    event.preventDefault();

    const raw_email = $("emailInput").value.trim();
    const title = $("emailTitle").value.trim();

    submitInvestigation(
      "email",
      {
        raw_email,
        ...(title ? { title } : {})
      },
      "emailForm"
    );
  });

  $("emlFile").addEventListener("change", async (event) => {
    const file = event.target.files && event.target.files[0];

    if (!file) return;

    if (file.size > 100000) {
      showMessage(
        "This file is larger than the backend's 100,000-character email limit."
      );

      event.target.value = "";

      return;
    }

    try {
      $("emailInput").value = await file.text();

      $("fileName").textContent = file.name;

      clearMessage();
    } catch {
      showMessage(
        "Could not read this file. Please paste the email content instead."
      );
    }
  });

  $("orgId").addEventListener("change", () => {
    try {
      orgId();

      clearMessage();

      state.investigationId = null;

      stopPolling();

      $("resultContent").classList.add("hidden");
      $("emptyState").classList.remove("hidden");

      loadHistory();
      loadDashboard();
    } catch (error) {
      showMessage(error.message);
    }
  });

  // -------------------------------
  // BACKEND HEALTH CHECK
  // -------------------------------

  fetch("/api/health")
    .then((response) =>
      response.ok ? response.json() : Promise.reject()
    )
    .then((data) => {
      if (data.status !== "healthy") {
        throw new Error("API health check failed");
      }

      loadHistory();
      loadDashboard();
    })
    .catch(() => {
      showToast(
        "Backend API is not reachable. Start the FastAPI server, then refresh this page."
      );
    });

  // -------------------------------
  // TOAST NOTIFICATION
  // -------------------------------

  function showToast(message) {
    const toast = $("toast");

    toast.textContent = message;

    toast.classList.remove("hidden");

    window.clearTimeout(showToast.timer);

    showToast.timer = window.setTimeout(
      () => toast.classList.add("hidden"),
      6500
    );
  }
})();
