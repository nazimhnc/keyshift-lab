"use strict";

const el = (id) => document.getElementById(id);
let session = "";
let latest = 0;
let busy = true;

async function action(name, values = {}) {
  const response = await fetch(name, {
    method: "POST", headers: {"Content-Type":"application/json"},
    body: JSON.stringify({session, ...values}), cache: "no-store"
  });
  if (!response.ok) throw new Error("KeyShift could not complete that action. Reopen the app if the session has ended.");
  return response.json();
}

function controls() {
  el("encrypt").disabled = !session || busy || !el("plain").value.length;
  el("decrypt").disabled = busy || !latest;
  el("strategy").disabled = !session || busy;
  el("show-experiment").disabled = !session;
}

async function change(task) {
  busy = true;
  controls();
  el("error").hidden = true;
  try {
    await task();
  } catch (err) {
    el("error").textContent = err.message;
    el("error").hidden = false;
  } finally {
    busy = false;
    controls();
  }
}

function cell(tr, content, className = "") {
  const td = tr.insertCell();
  td.className = className;
  td.textContent = content;
  return td;
}

function renderResults(result) {
  const fmt = new Intl.NumberFormat(undefined, {maximumFractionDigits:0});
  el("run-description").textContent = `Recorded experiment · ${result.trials} trials per strategy · ${fmt.format(result.messages)} messages per trial`;
  for (const row of result.rows) {
    const tr = el("results").insertRow();
    if (row.name.startsWith("AI-triggered")) tr.className = "highlight";
    cell(tr, row.name);
    const group = document.createElement("div");
    group.className = "bar-cell";
    cell(tr, "").append(group);
    const track = document.createElement("span");
    track.className = "track";
    track.setAttribute("aria-hidden", "true");
    const fill = document.createElement("span");
    fill.style.width = `${100 * row.mean / result.messages}%`;
    track.append(fill);
    const value = document.createElement("span");
    value.className = "bar-value";
    value.textContent = fmt.format(row.mean);
    group.append(track, value);
    cell(tr, fmt.format(row.worst), "mono");
  }
}

el("encrypt").onclick = () => change(async () => {
  const row = await action("encrypt", {plaintext:el("plain").value});
  latest = row.number;
  el("cipher").textContent = row.ciphertext;
  el("cipher").classList.remove("empty");
  el("recovery").hidden = true;
  el("recovered").textContent = "";
  el("history-empty").hidden = true;
  const tr = el("history").insertRow(0);
  cell(tr, String(row.number));
  cell(tr, row.fingerprint.match(/.{4}/g).join(" "), "mono");
  cell(tr, `${row.size} ${row.size === 1 ? "byte" : "bytes"}`);
  if (el("history").rows.length > 4) el("history").deleteRow(-1);
});
el("decrypt").onclick = () => change(async () => {
  const result = await action("decrypt", {number:latest});
  el("recovered").textContent = result.plaintext;
  el("recovery").hidden = false;
});
let selected = el("strategy").value;
el("strategy").onchange = () => change(async () => {
  const next = el("strategy").value;
  try { await action("strategy", {strategy:next}); }
  catch (err) { el("strategy").value = selected; throw err; }
  selected = next;
  latest = 0;
  el("cipher").textContent = "Encrypt a message to see its ciphertext.";
  el("cipher").classList.add("empty");
  el("recovery").hidden = true;
  el("recovered").textContent = "";
  el("history").replaceChildren();
  el("history-empty").hidden = false;
});
el("plain").oninput = controls;
el("plain").onkeydown = (event) => {
  if ((event.ctrlKey || event.metaKey) && event.key === "Enter" && !el("encrypt").disabled) {
    event.preventDefault(); el("encrypt").click();
  }
};
for (const id of ["encryption","experiment"]) {
  el("show-" + id).onclick = () => {
    for (const view of ["encryption","experiment"]) {
      el(view).hidden = id !== view;
      if (id === view) el("show-" + view).setAttribute("aria-current","page");
      else el("show-" + view).removeAttribute("aria-current");
    }
  };
}
controls();
change(async () => {
  const initial = await action("session");
  session = initial.session;
  renderResults(initial.results);
  setInterval(() => action("ping").catch(() => {}), 30000);
});
window.addEventListener("pagehide", event => {
  if (session && !event.persisted) {
    navigator.sendBeacon("close", new Blob([JSON.stringify({session})], {type:"application/json"}));
  }
});
