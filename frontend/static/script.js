const $ = id => document.getElementById(id);
const colors = { Safe: "#4ade80", Suspicious: "#facc15", Malicious: "#f87171" };

// textContent (never innerHTML) so scanned text cannot run code in the page
function add(parent, tag, text = "", className = "") {
  const el = document.createElement(tag);
  el.textContent = text;
  el.className = className;
  return parent.appendChild(el);
}

function highlight(parent, text, reasons) {
  const words = reasons.map(x => String(x.match || "")).filter(Boolean)
    .sort((a, b) => b.length - a.length)
    .map(w => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  if (!words.length) return;
  add(parent, "h3", "Highlighted text");
  const p = add(parent, "p", "", "preview");
  text.split(new RegExp(`(${words.join("|")})`, "gi"))
    .forEach((part, i) => add(p, i % 2 ? "mark" : "span", part));
}

async function loadDashboard() {
  const data = await (await fetch("/api/history")).json();
  const labels = Object.keys(colors);
  const total = labels.reduce((sum, l) => sum + (data.counts[l] || 0), 0);
  $("chart").replaceChildren();
  add($("chart"), "p", `Total scans: ${total}`);
  if (total) {
    let end = 0;
    const slices = labels.map(l => {
      const start = end;
      end += (data.counts[l] || 0) / total * 100;
      return `${colors[l]} ${start}% ${end}%`;
    });
    add($("chart"), "div", "", "pie").style.background = `conic-gradient(${slices.join(",")})`;
  }
  for (const l of labels) add($("chart"), "p", `● ${l}: ${data.counts[l] || 0}`, l);
  $("history").replaceChildren();
  for (const h of data.history) {
    const tr = add($("history"), "tr");
    for (const value of [h.time, h.type, h.preview, h.score]) add(tr, "td", value);
    add(tr, "td", h.label, h.label);
  }
}

$("scan").onclick = async () => {
  const box = $("result");
  const text = $("text").value.trim();
  box.hidden = false;
  box.replaceChildren();
  $("scan").disabled = true;
  try {
    const response = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ type: $("type").value, text })
    });
    const r = await response.json();
    if (!response.ok) return add(box, "p", r.error);
    add(box, "div", `${r.score}/100`, `score ${r.label}`);
    add(box, "h2", r.label, r.label);
        const advice = {
      Safe: "No warning signs found, but stay careful with unexpected messages.",
      Suspicious: "Verify with the sender through an official website or number before you act.",
      Malicious: "Do not click links, pay money or share OTPs. Block and report the sender."
    };
    add(box, "p", advice[r.label]);
        if (r.label === "Malicious") add(box, "p", "Lost money to fraud? Call 1930 or report at cybercrime.gov.in");
    add(box, "div", "", `meter ${r.label}`).style.width = `${r.score}%`;
    const list = add(box, "ul");
    for (const x of r.reasons) add(list, "li", `${x.reason}: "${x.match}"`);
    if (!r.reasons.length) add(list, "li", "No warning signs found. This does not guarantee it is safe.");
    highlight(box, text, r.reasons);
    for (const l of r.links) add(box, "p", `Link ${l.url}: ${l.label} (${l.score})`, l.label);
    await loadDashboard();
  } catch {
    add(box, "p", "Cannot reach the server. Is app.py still running?");
  } finally {
    $("scan").disabled = false;
  }
};

loadDashboard();
// Example and Clear buttons
function fill(type, text) {
  $("type").value = type;
  $("text").value = text;
  $("result").hidden = true;
}

const card = $("scan").parentElement;
add(card, "button", "Try a scam example").onclick = () =>
  fill("sms", "URGENT: Your bank account will be blocked today. Verify your OTP now at http://paypa1.com/login");
add(card, "button", "Try a safe example").onclick = () =>
  fill("sms", "Hi, are we still meeting at 5 pm in the library to practise our demo?");
add(card, "button", "Clear").onclick = () => fill($("type").value, "");

// "Scanning..." text while the scan runs
const runScan = $("scan").onclick;
$("scan").onclick = async () => {
  $("scan").textContent = "Scanning...";
  $("scan").disabled = true;
  try {
    await runScan();
  } finally {
    $("scan").textContent = "Scan";
    $("scan").disabled = false;
  }
};