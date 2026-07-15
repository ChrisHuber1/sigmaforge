"use strict";

const $ = (id) => document.getElementById(id);
const platformSel = $("platform"),
  tableInput = $("table"),
  input = $("input"),
  output = $("output"),
  notices = $("notices"),
  outLabel = $("outLabel");
let platforms = [];

const EXAMPLE = `title: "APT29 (Cozy Bear) Suspicious Command-Line Activity"
id: "example-apt29-suspicious-cmdline"
description: >
  Detects command-line activity that may be indicative of operations
  associated with APT29, also known as Cozy Bear.
status: experimental
logsource:
  product: windows
  service: sysmon
detection:
  selection:
    CommandLine|contains:
      - "APT29"
      - "CozyBear"
  condition: selection
fields:
  - CommandLine
  - Image
  - ParentImage
level: high`;

async function loadPlatforms() {
  try {
    platforms = await (await fetch("/api/platforms")).json();
    // Build options via the DOM (no innerHTML) so platform text is never parsed as markup.
    platformSel.replaceChildren();
    for (const p of platforms) {
      const opt = document.createElement("option");
      opt.value = p.key;
      opt.textContent = `${p.label} (${p.language})`;
      platformSel.appendChild(opt);
    }
    updateTableVisibility();
  } catch (e) {
    showNotice("Could not load platforms: " + e.message, "error");
  }
}

function currentPlatform() {
  return platforms.find((p) => p.key === platformSel.value);
}

function updateTableVisibility() {
  const p = currentPlatform();
  tableInput.classList.toggle("hidden", !(p && p.accepts_table));
}

function showNotice(msg, kind) {
  const div = document.createElement("div");
  div.className = "notice " + kind;
  div.textContent = msg;
  notices.appendChild(div);
}

async function translate() {
  notices.innerHTML = "";
  const p = currentPlatform();
  output.textContent = "Converting...";
  output.classList.remove("empty");
  try {
    const res = await fetch("/api/convert", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        rule: input.value,
        platform: platformSel.value,
        table: tableInput.value || null,
      }),
    });
    let data;
    try {
      data = await res.json();
    } catch {
      data = { error: "Server returned an unreadable response." };
    }
    if (!res.ok || data.error) {
      output.textContent = "";
      output.classList.add("empty");
      // Pydantic validation errors come back as {detail: [...]}
      const msg =
        data.error ||
        (Array.isArray(data.detail) ? data.detail.map((d) => d.msg).join("; ") : null) ||
        "Conversion failed.";
      showNotice(msg, "error");
      return;
    }
    outLabel.textContent = `${data.platform} · ${data.language}`;
    (data.warnings || []).forEach((w) => showNotice(w, "warn"));
    output.textContent = data.queries.length
      ? data.queries.join("\n\n")
      : "(no query produced)";
    output.classList.toggle("empty", data.queries.length === 0);
  } catch (e) {
    output.textContent = "";
    output.classList.add("empty");
    showNotice("Network error: " + e.message, "error");
  }
}

$("translate").addEventListener("click", translate);
platformSel.addEventListener("change", updateTableVisibility);
$("loadExample").addEventListener("click", () => (input.value = EXAMPLE));
$("copy").addEventListener("click", () => {
  navigator.clipboard.writeText(output.textContent);
});
input.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key === "Enter") translate();
});

loadPlatforms();
