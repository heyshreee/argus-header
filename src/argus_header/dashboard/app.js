"use strict";
const $ = selector => document.querySelector(selector);
const levels = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
const message = $("#message");
const form = $("form");
const prompts = {
  live: "Enter a public site you manage. Redirects stop at the first response.",
  saved: "Choose one saved scan or a batch. No target requests will be made.",
  compare: "Compare the same targets using the same rule configuration for meaningful score changes."
};
let mode = "live";
let session = null;
let pending = null;
let findings = [];

function add(parent, tag, text) {
  const node = document.createElement(tag);
  node.textContent = text ?? "—";
  parent.append(node);
  return node;
}

function rows(target, fields) {
  const parent = $(target);
  parent.replaceChildren();
  for (const [name, value] of Object.entries(fields)) {
    add(parent, "dt", name);
    add(parent, "dd", value || "—");
  }
}

function resetResults() {
  pending?.abort();
  pending = null;
  session = null;
  findings = [];
  $("#results").hidden = true;
  $("#save").disabled = true;
  for (const selector of ["#summary", "#findings", "#transport", "#cert", "#headers dl",
                           "#target", "#unmatched div", "#category", "#context", "#count"]) {
    $(selector).replaceChildren();
  }
  $("#headers").open = $("#unmatched").open = false;
  $("#search").value = $("#severity").value = "";
  for (const btn of form.querySelectorAll("button")) btn.disabled = false;
  message.className = "";
  message.textContent = prompts[mode];
}

function switchMode(next) {
  mode = next;
  form.reset();
  resetResults();
  for (const button of document.querySelectorAll("[data-mode]")) {
    button.setAttribute("aria-pressed", String(button.dataset.mode === mode));
  }
  $("#live").hidden = $("#url").disabled = mode !== "live";
  $("#files").hidden = $("#first").disabled = mode === "live";
  $("#secondLabel").hidden = $("#second").disabled = mode !== "compare";
  $("#fileLabel").textContent = mode === "compare" ? "Baseline JSON" : "Report JSON";
  $("#open").textContent = mode === "compare" ? "Compare" : "Open";
}

function filter() {
  const search = $("#search").value.trim().toLowerCase();
  const severity = $("#severity").value;
  const category = $("#category").value;
  const visible = findings.filter(item =>
    (!severity || item.severity === severity) &&
    (!category || item.category === category) &&
    [item.id, item.title, item.issue].some(s => String(s ?? "").toLowerCase().includes(search))
  );
  $("#count").textContent = visible.length + " of " + findings.length;
  const list = $("#findings");
  list.replaceChildren();
  if (!visible.length) {
    add(list, "p", findings.length ? "No findings match these filters." :
      mode === "compare" ? "No new or resolved findings." : "No findings in this report.");
  }
  for (const item of visible) {
    const detail = add(list, "details", "");
    const title = add(detail, "summary", "");
    if (item.change) add(title, "span", item.change === "new" ? "NEW" : "RESOLVED").className = item.change;
    add(title, "span", item.severity).className = item.severity;
    title.append(item.title || item.issue || item.id);
    if (item.impact || item.risk) add(detail, "p", item.impact || item.risk);
    if (item.recommendation || item.fix) add(detail, "p", item.recommendation || item.fix);
    add(detail, "small", [item.id, item.category, item.evidence].filter(Boolean).join(" · "));
  }
}

function resetFilters() {
  $("#search").value = $("#severity").value = $("#category").value = "";
  filter();
}

function selectTarget() {
  const index = $("#target").selectedIndex;
  const comparing = mode === "compare";
  $(".columns").classList.toggle("compare", comparing);
  $("aside").hidden = $("#headers").hidden = comparing;
  $("#headers").open = false;
  let stats;
  if (comparing) {
    const diff = session.comparison.comparisons[index];
    const details = session.details[index];
    stats = {Before: diff.score_before, After: diff.score_after,
      Change: (diff.score_delta > 0 ? "+" : "") + diff.score_delta,
      New: diff.new.length, Resolved: diff.fixed.length, Unchanged: details.unchanged};
    $("#context").textContent = "Score " + diff.posture.toLowerCase() + " · " + diff.target;
    findings = ["new", "fixed"].flatMap(change => details[change].map(item => ({...item, change})));
  } else {
    const data = session.reports[index];
    const info = data.connection;
    const cert = info?.certificate;
    $("#context").textContent = [mode === "live" ? "Live" : "Saved", data.scan.final_url || data.scan.target,
      data.scan.timestamp, data.scan.status && "HTTP " + data.scan.status].filter(Boolean).join(" · ");
    findings = [...data.findings];
    stats = {Score: data.score.value + "/100", Grade: data.score.grade};
    for (const level of levels) {
      const name = level.toLowerCase();
      stats[level[0] + name.slice(1)] = data.summary?.[name] ?? findings.filter(f => f.severity === level).length;
    }
    rows("#transport", {Protocol: info?.http_version, TLS: info?.https === false ? "Plain HTTP" : info?.tls?.version,
      Cipher: info?.tls?.cipher, ALPN: info?.tls?.alpn});
    rows("#cert", {Validity: cert?.status, Subject: cert?.subject, Issuer: cert?.issuer,
      From: cert?.valid_from, Until: cert?.valid_until, Remaining: cert?.days_remaining == null ? null : cert.days_remaining + " days",
      Names: cert?.names?.join(", ")});
    rows("#headers dl", data.headers ?? {});
  }
  $("#summary").replaceChildren();
  for (const [name, value] of Object.entries(stats)) add(add($("#summary"), "div", name), "strong", value);
  findings.sort((a,b) => levels.indexOf(a.severity) - levels.indexOf(b.severity));
  const categories = new Set(findings.map(item => item.category).filter(Boolean));
  $("#category").replaceChildren(new Option("All categories", ""));
  for (const category of [...categories].sort()) $("#category").add(new Option(category, category));
  resetFilters();
}

function showResults(data) {
  session = data;
  const diff = data.comparison;
  const targets = diff ? diff.comparisons.map(c => c.target) : data.reports.map(r => r.scan.target);
  targets.forEach((name,i) => $("#target").add(new Option(name, String(i))));
  $("#targetLabel").hidden = targets.length < 2;
  $("#unmatched").hidden = !diff || !(diff.added_targets.length || diff.removed_targets.length);
  if (diff) {
    for (const name of diff.added_targets) add($("#unmatched div"), "p", "Added · " + name);
    for (const name of diff.removed_targets) add($("#unmatched div"), "p", "Removed · " + name);
  }
  selectTarget();
  $("#save").disabled = false;
  $("#save").textContent = diff ? "Download comparison" : "Save JSON";
  $("#results").hidden = false;
  const plural = targets.length === 1 ? "" : "s";
  message.textContent = diff ? "Compared " + targets.length + " matching target" + plural + ". " +
    diff.added_targets.length + " added, " + diff.removed_targets.length + " removed." :
    mode === "live" ? "Analysis complete." : "Loaded " + targets.length + " saved report" + plural + ".";
}

function request() {
  if (mode === "live") return ["/review", {"Content-Type":"application/json"}, JSON.stringify($("#url").value.trim())];
  const first = $("#first").files[0];
  const files = mode === "saved" ? [first] : [first, $("#second").files[0]];
  if (files.some(file => !file.size || file.size > 5*1024*1024)) throw new Error("Choose nonempty files up to 5 MiB each.");
  if (mode === "saved") return ["/reports", {"Content-Type":"application/json"}, first];
  return ["/compare", {"Content-Type":"application/octet-stream", "X-Baseline-Bytes":String(first.size)}, new Blob(files)];
}

form.onsubmit = async event => {
  event.preventDefault();
  resetResults();
  const controller = new AbortController();
  pending = controller;
  for (const btn of form.querySelectorAll("button")) btn.disabled = true;
  message.textContent = mode === "live" ? "Waiting for response headers…" : "Reading saved reports…";
  try {
    const [path, headers, body] = request();
    const response = await fetch(path, {method:"POST", headers, body, signal:controller.signal});
    const data = await response.json();
    if (controller !== pending) return;
    if (!response.ok) throw new Error(data.error);
    showResults(mode === "live" ? {reports:[data]} : data);
  } catch (error) {
    if (controller !== pending) return;
    resetResults();
    message.className = "error";
    message.textContent = error.message;
  } finally {
    if (pending === controller) {
      pending = null;
      for (const btn of form.querySelectorAll("button")) btn.disabled = false;
    }
  }
};
$("#save").onclick = () => {
  const data = session.comparison ?? session.reports[$("#target").selectedIndex];
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([JSON.stringify(data,null,2)], {type:"application/json"}));
  link.download = session.comparison ? "argus-comparison.json" : "argus-report.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
};
for (const button of document.querySelectorAll("[data-mode]")) button.onclick = () => switchMode(button.dataset.mode);
$("#clear").onclick = () => switchMode(mode);
$("#target").onchange = selectTarget;
$("#first").onchange = $("#second").onchange = resetResults;
$("#search").oninput = $("#severity").onchange = $("#category").onchange = filter;
$("#reset").onclick = resetFilters;
switchMode("live");
