"use strict";

// Unlocks data.json in the browser and draws it. Findings come from other people's pages, so
// everything is inserted as text, and only LinkedIn and mail links are made clickable.

const $ = (selector) => document.querySelector(selector);
const bytes = (base64) => Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
const EMAIL = /^[^\s@<>"',;?&#%]+@[^\s@<>"',;?&#%]+\.[a-z]{2,24}$/i;

async function keyFor(index, passphrase) {
  const secret = new TextEncoder().encode(passphrase.normalize("NFC"));
  const material = await crypto.subtle.importKey("raw", secret, "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt: bytes(index.salt), iterations: index.iterations },
    material, { name: "AES-GCM", length: 256 }, false, ["decrypt"]
  );
}

async function unseal(key, box) {
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes(box.iv) }, key, bytes(box.data));
  return JSON.parse(new TextDecoder().decode(plain));
}

async function fetchJson(path) {
  const response = await fetch(path, { cache: "no-cache" });
  if (!response.ok) throw new Error(`${path}: HTTP ${response.status}`);
  return response.json();
}

/** Every run is a locked file of its own; the index names them, newest first. */
async function load(passphrase) {
  const index = await fetchJson("data.json");
  const key = await keyFor(index, passphrase);
  return Promise.all(index.runs.map(async (name) => unseal(key, await fetchJson(`runs/${encodeURIComponent(name)}`))));
}

function el(tag, attributes = {}, ...children) {
  const node = document.createElement(tag);
  // An empty string is a real value: it is what the "All" options of the filters carry.
  for (const [name, value] of Object.entries(attributes)) if (value !== undefined) node.setAttribute(name, value);
  node.append(...children.filter((child) => child !== null && child !== undefined && child !== ""));
  return node;
}

function linkedin(value) {
  try {
    const url = new URL(value);
    return url.protocol === "https:" && /(^|\.)linkedin\.com$/.test(url.hostname) ? url.href : "";
  } catch {
    return "";
  }
}

const external = (href, label) => (href ? el("a", { href, target: "_blank", rel: "noopener noreferrer" }, label) : null);
const when = (iso) => new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
const emails = (lead) => (lead.posterEmails || []).filter((address) => EMAIL.test(address));
const heading = (lead) => lead.title || `Hiring post by ${lead.posterName || "an unnamed author"}`;
const filtered = (rejected) => Object.entries(rejected || {}).map(([reason, n]) => `${reason}: ${n}`).join(", ");

function tiles(runs, leads) {
  const figures = [
    ["Runs", runs.length], ["Leads in all runs", leads.length],
    ["Leads in latest run", runs[0] ? runs[0].leads.length : 0], ["With an email", leads.filter((l) => emails(l).length).length]
  ];
  $("#tiles").replaceChildren(...figures.map(([label, value]) => el("div", { class: "tile" },
    el("strong", {}, String(value)), el("span", {}, label))));
}

function runRow(run) {
  const warnings = (run.warnings || []).flatMap((w) => w.split("; "));
  const list = warnings.length
    ? el("details", {}, el("summary", {}, `${warnings.length} warning(s)`), el("ul", {}, ...warnings.map((w) => el("li", {}, w))))
    : "None";
  return el("tr", {},
    el("td", {}, when(run.at)), el("td", {}, run.source), el("td", { class: "num" }, String(run.found)),
    el("td", { class: "num" }, String(run.leads.length)), el("td", {}, filtered(run.rejected) || "None"), el("td", {}, list));
}

/** What a lead's link leads to; one without a link of its own points at a search or the author. */
function linkLabel(lead) {
  if (lead.type === "job") return lead.permalink === false ? "Search LinkedIn" : "Job page";
  return lead.permalink === false ? "Author's posts" : "Post";
}

function card(lead) {
  const place = [lead.company, lead.location, lead.remote ? "remote" : ""].filter(Boolean).join(" · ");
  const person = [lead.posterName, lead.posterTitle].filter(Boolean).join(", ");
  const links = [
    external(linkedin(lead.url), linkLabel(lead)),
    external(linkedin(lead.posterUrl), "Profile"),
    ...emails(lead).map((address) => el("a", { href: `mailto:${address}` }, address))
  ].filter(Boolean);
  return el("article", {},
    el("div", { class: "title" }, el("span", { class: "score", title: "Score" }, String(lead.score ?? "")), el("h3", {}, heading(lead))),
    el("p", { class: "meta" }, [lead.track, lead.type, lead.postedAt, when(lead.runAt)].filter(Boolean).join(" · ")),
    place ? el("p", {}, place) : null,
    person ? el("p", { class: "meta" }, person) : null,
    lead.note ? el("p", { class: "note" }, lead.note) : null,
    links.length ? el("p", { class: "links" }, ...links) : null,
    lead.text ? el("details", {}, el("summary", {}, "Full text"), el("p", { class: "text" }, lead.text)) : null);
}

function matches(lead) {
  const run = $("#run-filter").value;
  const track = $("#track-filter").value;
  const words = $("#search").value.trim().toLowerCase();
  const haystack = [heading(lead), lead.company, lead.location, lead.posterName, lead.posterTitle, lead.text].join(" ").toLowerCase();
  return (!run || lead.runAt === run) && (!track || lead.track === track)
    && (!$("#mail-filter").checked || emails(lead).length > 0) && (!words || haystack.includes(words));
}

function show(runs) {
  const leads = runs.flatMap((run) => run.leads.map((lead) => ({ ...lead, runAt: run.at })));
  const draw = () => {
    const visible = leads.filter(matches);
    $("#count").textContent = `${visible.length} of ${leads.length} leads`;
    $("#leads").replaceChildren(...visible.map(card));
  };
  tiles(runs, leads);
  $("#runs tbody").replaceChildren(...runs.map(runRow));
  $("#run-filter").replaceChildren(el("option", { value: "" }, "All runs"), ...runs.map((r) => el("option", { value: r.at }, when(r.at))));
  const tracks = [...new Set(leads.map((l) => l.track).filter(Boolean))];
  $("#track-filter").replaceChildren(el("option", { value: "" }, "All tracks"), ...tracks.map((t) => el("option", { value: t }, t)));
  for (const id of ["#run-filter", "#track-filter", "#search", "#mail-filter"]) $(id).addEventListener("input", draw);
  $("#updated").textContent = runs[0] ? `Latest run ${when(runs[0].at)}` : "No runs yet";
  $("#unlock").hidden = true;
  $("#board").hidden = false;
  draw();
}

function fail(message) {
  $("#error").textContent = message;
  $("#error").hidden = false;
}

$("#unlock").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("#error").hidden = true;
  const button = $("#unlock button");
  button.disabled = true;
  try {
    show(await load($("#passphrase").value.trim()));
    $("#passphrase").value = "";
  } catch (err) {
    fail(err.name === "OperationError" ? "That passphrase does not open this dashboard." : `Could not load the dashboard: ${err.message}`);
  } finally {
    button.disabled = false;
  }
});

// Only the copy served from this PC takes the passphrase from the address (npm run leads:dashboard:open);
// the public page never reads it from there.
if (["127.0.0.1", "localhost"].includes(location.hostname) && location.hash.length > 1) {
  const passphrase = decodeURIComponent(location.hash.slice(1));
  history.replaceState(null, "", location.pathname);
  load(passphrase).then(show).catch((err) => fail(err.name === "OperationError" ? "That passphrase does not open this dashboard." : `Could not load the dashboard: ${err.message}`));
}
