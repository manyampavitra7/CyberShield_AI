const $ = id => document.getElementById(id);

// textContent (never innerHTML) so scanned text cannot run code in the page
function add(parent, tag, text = "", className = "") {
  const el = document.createElement(tag);
  el.textContent = text;
  el.className = className;
  return parent.appendChild(el);
}

async function loadDashboard() {
  const data = await (await fetch("/api/history")).json();
  const labels = ["Safe", "Suspicious", "Malicious"];
  const total = labels.reduce((sum, l) => sum + (data.counts[l] || 0), 0);
  $("chart").replaceChildren();
  add($("chart"), "p", `Total scans: ${total}`);
  for (const label of labels) {
    const n = data.counts[label] || 0;
    const row = add($("chart"), "div", "", label);
    add(row, "div", `${label}: ${n}`);
    add(row, "div", "", "bar").style.width = `${total ? (n / total) * 100 : 0}%`;
  }
  $("history").replaceChildren();
  for (const h of data.history) {
    const tr = add($("history"), "tr");
    for (const value of [h.time, h.type, h.preview, h.score]) add(tr, "td", value);
    add(tr, "td", h.label, h.label);
  }
}

$("scan").onclick = async () => {
  const box = $("result");
  box.hidden = false;
  box.replaceChildren();
  try {
    const response = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ type: $("type").value, text: $("text").value })
    });
    const r = await response.json();
    if (!response.ok) return add(box, "p", r.error);
    add(box, "h2", `${r.label} - risk score ${r.score}/100`, r.label);
    const list = add(box, "ul");
    for (const x of r.reasons) add(list, "li", `${x.reason}: "${x.match}"`);
    if (!r.reasons.length) add(list, "li", "No warning signs found. This does not guarantee it is safe.");
    for (const l of r.links) add(box, "p", `Link ${l.url}: ${l.label} (${l.score})`, l.label);
    await loadDashboard();
  } catch {
    add(box, "p", "Cannot reach the server. Is app.py still running?");
  }
};

loadDashboard();
