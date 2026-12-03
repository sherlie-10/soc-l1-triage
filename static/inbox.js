const filters = ["search", "route", "status"].map((id) => document.getElementById(id));
const [search, route, status] = filters;
const tickets = [...document.querySelectorAll("article[data-route]")];

function updateQueue() {
  const query = search.value.trim().toLowerCase();
  let visible = 0;
  for (const ticket of tickets) {
    const state = ticket.dataset.status;
    const matchesStatus = !status.value || state === status.value ||
      (status.value === "active" && state !== "closed");
    ticket.hidden = !matchesStatus || (route.value && route.value !== ticket.dataset.route) ||
      !ticket.dataset.search.toLowerCase().includes(query);
    if (!ticket.hidden) visible++;
  }
  document.getElementById("results").textContent = visible + (visible === 1 ? " ticket" : " tickets");
  document.getElementById("empty").hidden = visible !== 0;
}

for (const filter of filters) filter.addEventListener("input", updateQueue);
updateQueue();

for (const button of document.querySelectorAll(".copy")) {
  button.addEventListener("click", async () => {
    const section = button.closest("details");
    const draft = section.querySelector("textarea");
    const feedback = section.querySelector("[role=status]");
    try {
      await navigator.clipboard.writeText(draft.value);
      feedback.textContent = "Copied";
    } catch {
      draft.focus();
      draft.select();
      feedback.textContent = "Draft selected. Use your copy shortcut.";
    }
  });
}

for (const select of document.querySelectorAll('select[name="action"]')) {
  const category = select.form.querySelector("[data-closure]");
  function updateClosure() {
    category.hidden = select.value !== "close";
    category.querySelector("select").disabled = category.hidden;
  }
  select.addEventListener("change", updateClosure);
  updateClosure();
}

for (const link of document.querySelectorAll('#handover a[href^="#ticket-"]')) {
  link.addEventListener("click", () => {
    for (const filter of filters) filter.value = "";
    updateQueue();
  });
}
for (const link of document.querySelectorAll('nav a[href="#handover"], nav a[href="#advisories"]')) {
  link.addEventListener("click", () => { document.querySelector(link.hash).open = true; });
}

const sync = document.getElementById("sync-feed");
sync.addEventListener("click", async () => {
  const feedback = document.getElementById("feed-feedback");
  sync.disabled = true;
  feedback.textContent = "Checking source…";
  try {
    const response = await fetch("/advisories/sync", {method: "POST"});
    if (!response.ok || !(await response.json()).ok) throw new Error("Catalog unavailable. Saved advisories remain visible.");
    location.hash = "advisories";
    location.reload();
  } catch (failure) {
    feedback.textContent = failure.message;
    sync.disabled = false;
  }
});
if (location.hash === "#advisories") document.getElementById("advisories").open = true;

document.addEventListener("submit", async (event) => {
  const form = event.target;
  if (!form.matches("form[data-ticket]")) return;
  event.preventDefault();
  const button = form.querySelector("button");
  const error = form.querySelector("[role=alert]");
  button.disabled = true;
  error.textContent = "";
  const endpoint = form.dataset.endpoint || "actions";
  const fields = Object.fromEntries(new FormData(form));
  if (endpoint === "assignment" && !fields.owner.trim()) fields.owner = null;
  try {
    const response = await fetch("/tickets/" + form.dataset.ticket + "/" + endpoint, {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(fields)
    });
    if (!response.ok) {
      const body = await response.json();
      throw new Error(typeof body.detail === "string" ? body.detail : "Check the form fields.");
    }
    location.reload();
  } catch (failure) {
    error.textContent = failure.message;
    button.disabled = false;
  }
});
