"use strict";

const byTestId = (id) => document.querySelector(`[data-testid="${id}"]`);
const form = document.querySelector("#access-form");
const tokenInput = byTestId("dashboard-token");
const openButton = byTestId("dashboard-open");
const refreshButton = byTestId("dashboard-refresh");
const errorMessage = byTestId("dashboard-error");
const feedback = document.querySelector("#feedback");
const filter = byTestId("exposures-ecosystem");
const fleet = document.querySelector("#fleet");
const rows = byTestId("exposures");
const table = document.querySelector("#exposure-table");
const empty = document.querySelector("#empty-exposures");
const exposureCount = document.querySelector("#exposure-count");
const summaryFields = new Map([
  ["day", "summary-day"], ["open_exposures", "summary-open-exposures"],
  ["overdue", "summary-overdue"], ["exploited_open", "summary-exploited-open"],
  ["risk", "summary-risk"],
]);
let activeToken;
let inFlight;

class AccessError extends Error {}

async function readJson(path, token, signal) {
  const response = await fetch(path, {
    headers: { Authorization: `Bearer ${token}` }, cache: "no-store", signal,
  });
  if ([401, 403].includes(response.status)) throw new AccessError();
  if (!response.ok) throw new Error("Could not read fleet.");
  return JSON.parse(await response.text(), (key, value, context) => {
    if ((summaryFields.has(key) || key === "fix_by") && /^\d+$/.test(context?.source ?? "")) {
      return context.source;
    }
    return value;
  });
}

function cell(row, key, label, text, className = "") {
  const item = document.createElement("td");
  item.dataset.label = label;
  item.dataset.testid = `${row.dataset.testid}-${key}`;
  if (className) item.className = className;
  if (text !== null) item.textContent = text;
  row.append(item);
  return item;
}

function exposureRow(exposure) {
  const row = document.createElement("tr");
  row.dataset.testid = `exposure-${exposure.deployment_id}/${exposure.advisory_id}`;
  const identity = document.createElement("td");
  const deployment = document.createElement("span");
  deployment.className = "deployment";
  deployment.textContent = exposure.deployment_id;
  const advisory = document.createElement("span");
  advisory.className = "advisory";
  advisory.textContent = exposure.advisory_id;
  identity.append(deployment, advisory);
  row.append(identity);
  cell(row, "package", "Package", `${exposure.ecosystem} ${exposure.package}`);
  cell(row, "version", "Version", exposure.version, "version");
  cell(row, "due", "Fix by day", String(exposure.fix_by), "fix-by");
  const state = exposure.exploited ? "exploited" : exposure.overdue ? "overdue" : "open";
  const badge = document.createElement("span");
  badge.className = `state ${state}`;
  badge.textContent = state;
  cell(row, "state", "State", null).append(badge);
  return row;
}

function render(summary, result) {
  for (const [field, testId] of summaryFields) byTestId(testId).textContent = String(summary[field]);
  rows.replaceChildren(...result.exposures.map(exposureRow));
  const count = result.exposures.length;
  exposureCount.textContent = `Showing ${result.has_more ? "first " : ""}${count} ${count === 1 ? "exposure" : "exposures"}`;
  empty.hidden = count !== 0;
  table.hidden = count === 0;
  fleet.hidden = false;
  refreshButton.hidden = false;
}

async function loadFleet(token, opening = false) {
  inFlight?.abort();
  const controller = new AbortController();
  inFlight = controller;
  if (opening) {
    activeToken = undefined;
    fleet.hidden = true;
    refreshButton.hidden = true;
  }
  errorMessage.hidden = true;
  feedback.textContent = "Loading fleet…";
  feedback.hidden = false;
  openButton.disabled = true;
  refreshButton.disabled = true;
  const query = new URLSearchParams({ limit: "50" });
  if (filter.value) query.set("ecosystem", filter.value);

  try {
    const [summary, result] = await Promise.all([
      readJson("/summary", token, controller.signal),
      readJson(`/exposures?${query}`, token, controller.signal),
    ]);
    if (inFlight !== controller) return;
    activeToken = token;
    render(summary, result);
    feedback.hidden = true;
  } catch (error) {
    if (inFlight !== controller) return;
    if (error instanceof AccessError) {
      activeToken = undefined;
      fleet.hidden = true;
      refreshButton.hidden = true;
      errorMessage.textContent = "The operations token is invalid. Check it and try again.";
      errorMessage.hidden = false;
      feedback.hidden = true;
    } else {
      feedback.textContent = "The fleet could not be loaded. Try again.";
    }
  } finally {
    if (inFlight === controller) {
      openButton.disabled = false;
      refreshButton.disabled = false;
    }
  }
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  const token = tokenInput.value;
  if (!token || /[^\t\x20-\xff]/.test(token)) {
    activeToken = undefined;
    fleet.hidden = true;
    refreshButton.hidden = true;
    errorMessage.textContent = "Enter a valid operations token.";
    errorMessage.hidden = false;
    feedback.hidden = true;
    return;
  }
  loadFleet(token, true);
});
refreshButton.addEventListener("click", () => loadFleet(activeToken));
filter.addEventListener("change", () => loadFleet(activeToken));
