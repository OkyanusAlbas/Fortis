"""Triage web page and API. Written with Claude (Anthropic)."""
from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from ..triage import decide, run_triage

router = APIRouter(prefix="/triage", tags=["triage"])


class Alert(BaseModel):
    alert: str = Field(min_length=10, max_length=4000)


class Decision(BaseModel):
    approved: bool
    note: str = Field(default="", max_length=1000)


@router.post("/run")
async def run(body: Alert):
    try:
        return await run_triage(body.alert)
    except ValueError as error:
        raise HTTPException(502, str(error))


@router.post("/{draft_id}/decision")
async def decision(draft_id: str, body: Decision):
    result = decide(draft_id, body.approved, body.note)
    if result is None:
        raise HTTPException(404, "Draft not found")
    return result["decision"]


# textContent is used throughout, so alert or model text can never run as HTML.
PAGE = """<!doctype html><meta charset="utf-8"><title>Fortis triage</title>
<style>body{font:15px system-ui;max-width:760px;margin:24px auto;padding:0 16px}
textarea,input{width:100%;box-sizing:border-box}pre{white-space:pre-wrap;background:#f2f2f2;padding:12px}
button{padding:8px 16px;margin:8px 8px 8px 0}</style>
<h1>Alert triage</h1><textarea id="alert" rows="6" placeholder="Paste an alert"></textarea>
<button id="go">Draft triage</button><p id="status"></p><pre id="out" hidden></pre>
<div id="review" hidden><input id="note" placeholder="Analyst note">
<button id="yes">Approve</button><button id="no">Reject</button></div>
<script>
const $ = id => document.getElementById(id); let current;
async function post(url, body) {
  const r = await fetch(url, {method: "POST", headers: {"Content-Type": "application/json"},
                              body: JSON.stringify(body)});
  const data = await r.json(); if (!r.ok) throw new Error(JSON.stringify(data.detail)); return data;
}
$("go").onclick = async () => {
  $("status").textContent = "Working, this can take a few minutes..."; $("go").disabled = true;
  $("out").hidden = $("review").hidden = true;
  try {
    const r = await post("/triage/run", {alert: $("alert").value}); current = r.id;
    const d = r.draft, c = r.checks;
    $("out").textContent = (r.warnings || []).map(w => "WARNING: " + w + "\\n").join("") + `Severity: ${d.severity}\\nEscalate to: ${d.escalate_to}\\n\\n${d.summary}\\n\\n` +
      d.actions.map((a, i) => `${i + 1}. ${a.text} [${(a.cites || []).join(", ")}]`).join("\\n") +
      `\\n\\nUnknown citations: ${c.unknown_citations.join(", ") || "none"}; uncited actions: ${c.uncited_actions}` +
      "\\n\\nEvidence\\n" + Object.entries(r.evidence).map(([k, v]) => `[${k}] ${v}`).join("\\n");
    $("out").hidden = $("review").hidden = false; $("status").textContent = "Draft. Check it before approving.";
  } catch (e) { $("status").textContent = e.message; }
  $("go").disabled = false;
};
async function judge(approved) {
  try { await post(`/triage/${current}/decision`, {approved, note: $("note").value});
        $("status").textContent = approved ? "Approved and saved." : "Rejected and saved.";
        $("review").hidden = true;
  } catch (e) { $("status").textContent = e.message; }
}
$("yes").onclick = () => judge(true); $("no").onclick = () => judge(false);
</script>"""


@router.get("", response_class=HTMLResponse)
async def page():
    return PAGE
