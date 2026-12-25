"use strict";
const $ = selector => document.querySelector(selector);
const levels = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
const message = $("#message");
let report;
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
function render(data) {
  report = data;
  $("#save").hidden = !data;
  $("#headers").hidden = !data;
  const info = data?.connection;
  const cert = info?.certificate;
  const summary = $("#summary");
  summary.replaceChildren();
  const stats = {Score: data && data.score.value + "/100", Grade: data?.score.grade,
    Critical: data?.summary.critical, High: data?.summary.high,
    Medium: data?.summary.medium, Low: data?.summary.low};
  for (const [key, value] of Object.entries(stats)) add(add(summary, "div", key), "strong", value);
  rows("#transport", {Protocol: info?.http_version, TLS: info?.https === false ? "Plain HTTP" : info?.tls?.version,
    Cipher: info?.tls?.cipher, ALPN: info?.tls?.alpn});
  rows("#cert", {Validity: cert?.status, Subject: cert?.subject, Issuer: cert?.issuer,
    From: cert?.valid_from, Until: cert?.valid_until, Remaining: cert?.days_remaining == null ? null : cert.days_remaining + " days",
    Names: cert?.names.join(", ")});
  rows("#headers dl", data?.headers ?? {});
  const list = $("#findings");
  list.replaceChildren();
  if (!data) {
    add(list, "p", "Recommendations will appear here in severity order.");
    return;
  }
  if (!data.findings.length) add(list, "p", "No header findings for this response.");
  const rank = f => levels.indexOf(f.severity);
  for (const item of [...data.findings].sort((a,b) => rank(a)-rank(b))) {
    const detail = add(list, "details", "");
    const title = add(detail, "summary", "");
    add(title, "span", item.severity).className = item.severity;
    title.append(item.title);
    add(detail, "p", item.impact);
    add(detail, "p", item.recommendation);
    add(detail, "small", item.id + " · " + item.evidence);
  }
}
$("form").onsubmit = async event => {
  event.preventDefault();
  const button = $("form button");
  button.disabled = true;
  message.className = "";
  message.textContent = "Waiting for response headers…";
  render(null);
  try {
    const response = await fetch("/review", {method:"POST", headers:{"Content-Type":"application/json"},
      body:JSON.stringify($("#url").value.trim())});
    const data = await response.json();
    if (!response.ok) throw new Error(data.error);
    render(data);
    message.textContent = data.scan.final_url + " · HTTP " + data.scan.status + " · " + data.scan.duration_seconds + " s";
  } catch (err) {
    message.className = "error";
    message.textContent = err.message;
  } finally {
    button.disabled = false;
  }
};
$("#save").onclick = () => {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([JSON.stringify(report,null,2)], {type:"application/json"}));
  link.download = "argus-" + report.scan.id + ".json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
};
render(null);
