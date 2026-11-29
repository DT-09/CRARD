(() => {
  const $ = (id) => document.getElementById(id);
  const form = $("case-form");
  const evidenceList = $("evidence-list");
  let generated = null;

  const toUtc = (value, required = false) => {
    if (!value) {
      if (required) throw new Error("Complete all required timestamps.");
      return null;
    }
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) throw new Error("A timestamp is invalid.");
    return date.toISOString();
  };
  const addCalendarMonth = (iso) => {
    const date = new Date(iso);
    const day = date.getUTCDate();
    date.setUTCDate(1);
    date.setUTCMonth(date.getUTCMonth() + 1);
    const lastDay = new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth() + 1, 0)).getUTCDate();
    date.setUTCDate(Math.min(day, lastDay));
    return date.toISOString();
  };
  const stable = (value) => {
    if (Array.isArray(value)) return value.map(stable);
    if (value && typeof value === "object") return Object.keys(value).sort().reduce((out, key) => { out[key] = stable(value[key]); return out; }, {});
    return value;
  };
  const fmt = (iso) => iso ? new Date(iso).toLocaleString(undefined, {dateStyle:"medium",timeStyle:"short",timeZone:"UTC"}) + " UTC" : "Trigger not set";
  const addEvidenceRow = () => {
    const row = document.createElement("div");
    row.className = "evidence-item";
    const desc = document.createElement("input");
    desc.maxLength = 240; desc.placeholder = "Evidence description"; desc.setAttribute("aria-label","Evidence description");
    const ref = document.createElement("input");
    ref.maxLength = 240; ref.placeholder = "Reference / filename"; ref.setAttribute("aria-label","Evidence reference or filename");
    const remove = document.createElement("button");
    remove.type = "button"; remove.className = "remove"; remove.textContent = "Remove";
    remove.addEventListener("click", () => row.remove());
    row.append(desc, ref, remove);
    evidenceList.append(row);
  };
  const updateEventFields = () => {
    const vulnerability = $("event-type").value === "actively_exploited_vulnerability";
    $("corrective-wrap").hidden = !vulnerability;
    $("notification-wrap").hidden = vulnerability;
  };
  $("event-type").addEventListener("change", updateEventFields);
  $("add-evidence").addEventListener("click", addEvidenceRow);
  addEvidenceRow();

  form.addEventListener("reset", () => {
    setTimeout(() => {
      evidenceList.replaceChildren(); addEvidenceRow(); generated = null;
      $("empty-state").hidden = false; $("result").style.display = "none"; $("status").textContent = "";
      updateEventFields();
    }, 0);
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    $("status").textContent = "Building case pack…";
    try {
      const eventType = $("event-type").value;
      const awareness = toUtc($("awareness").value, true);
      const corrective = eventType === "actively_exploited_vulnerability" ? toUtc($("corrective").value) : null;
      const notification = eventType === "severe_product_security_incident" ? toUtc($("notification").value) : null;
      const decision = $("decision").value;
      const reviewer = $("reviewer").value.trim();
      const reviewedAt = toUtc($("reviewed-at").value);
      if (["REPORTABLE_BY_APPROVED_REVIEW","NOT_REPORTABLE_BY_APPROVED_REVIEW"].includes(decision) && (!reviewer || !reviewedAt)) {
        throw new Error("An approved reviewer name and review timestamp are required for a final review state.");
      }
      const early = new Date(new Date(awareness).getTime() + 24 * 3600000).toISOString();
      const main = new Date(new Date(awareness).getTime() + 72 * 3600000).toISOString();
      const final = eventType === "actively_exploited_vulnerability" && corrective
        ? new Date(new Date(corrective).getTime() + 14 * 86400000).toISOString()
        : eventType === "severe_product_security_incident" && notification ? addCalendarMonth(notification) : null;
      const evidence = [...evidenceList.querySelectorAll(".evidence-item")].map((row) => {
        const inputs = row.querySelectorAll("input");
        return {description: inputs[0].value.trim(), reference: inputs[1].value.trim(), collected_at: null, sha256: null, owner: ""};
      }).filter((item) => item.description || item.reference);
      if (evidence.some(item => !item.description)) throw new Error("Every evidence item needs a description.");
      const pack = {
        schema_version:"1.0",
        generated_at_utc:new Date().toISOString(),
        case:{
          case_id:$("case-id").value.trim(),
          manufacturer:$("manufacturer").value.trim(),
          product:$("product").value.trim(),
          event_type:eventType,
          awareness_at:awareness,
          decision,
          reviewer:reviewer || null,
          reviewed_at:reviewedAt,
          summary:$("summary").value.trim(),
          affected_versions:[],
          known_exploitation_evidence:"",
          product_impact_assessment:"",
          mitigations:[],
          customer_communications:[]
        },
        deadlines:{
          awareness_at_utc:awareness,
          early_warning_due_utc:early,
          main_notification_due_utc:main,
          final_report_due_utc:final,
          final_report_trigger:eventType === "actively_exploited_vulnerability" ? "14 days after a corrective or mitigating measure is available" : "1 calendar month after the 72-hour incident notification",
          note:"Planning calculation only. Confirm the applicable legal trigger and current official guidance."
        },
        evidence_register:evidence,
        action_checklist:[
          {task:"Preserve the original alert, source and timestamps",status:"OPEN"},
          {task:"Confirm product/component relationship and affected versions",status:"OPEN"},
          {task:"Assess exploitability and product impact with a qualified reviewer",status:"OPEN"},
          {task:"Record an approved reportability decision and rationale",status:"OPEN"},
          {task:"Prepare required notification information",status:"OPEN"},
          {task:"Submit through the official CRA Single Reporting Platform if required",status:"OPEN"},
          {task:"Record the submission receipt and follow-up milestones",status:"OPEN"}
        ],
        limitations:[
          "This pack is an operational record, not legal advice or a legal reportability determination.",
          "Deadlines are calculated from supplied timestamps; incorrect awareness or trigger timestamps produce incorrect results.",
          "The tool does not submit reports, contact authorities, monitor continuously or provide on-call coverage.",
          "A vulnerability database match is not proof of product impact or active exploitation.",
          "Do not place secrets, credentials or unnecessary personal data in this file."
        ]
      };
      const canonical = JSON.stringify(stable(pack));
      const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical));
      const hash = [...new Uint8Array(digest)].map(byte => byte.toString(16).padStart(2,"0")).join("");
      pack.integrity = {sha256_of_pack_before_integrity_field:hash};
      generated = pack;
      $("out-case").textContent = pack.case.case_id;
      $("out-24").textContent = fmt(early);
      $("out-72").textContent = fmt(main);
      $("out-final").textContent = fmt(final);
      $("out-hash").textContent = hash;
      $("empty-state").hidden = true;
      $("result").style.display = "block";
      $("status").textContent = "Case pack generated locally. Download it before closing this page.";
    } catch (error) {
      $("status").textContent = error.message || "Could not generate the case pack.";
    }
  });

  $("download-json").addEventListener("click", () => {
    if (!generated) return;
    const blob = new Blob([JSON.stringify(generated,null,2) + "\n"], {type:"application/json"});
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url; link.download = generated.case.case_id.replace(/[^a-zA-Z0-9._-]/g,"_") + "-case-pack.json";
    link.click(); URL.revokeObjectURL(url);
  });
  $("print-report").addEventListener("click", () => { if (generated) window.print(); });
  updateEventFields();
})();