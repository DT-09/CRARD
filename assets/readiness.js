(() => {
  const questions = [
    {
      title: "Can you map a component signal to the exact products and versions you ship?",
      help: "Think SBOM coverage, package identifiers, firmware versions, product families and distribution history.",
      options: [
        ["Yes — maintained and version-linked", "yes"],
        ["Partly — gaps or stale records remain", "partial"],
        ["No — product/component mapping is mostly manual", "no"]
      ],
      gap: "Build a maintained product-to-component inventory. Record component identifiers, versions, product releases, support status and the source/date of each SBOM."
    },
    {
      title: "Do you have a repeatable process for receiving vulnerability signals?",
      help: "Consider supplier advisories, OSV/CVE feeds, CISA KEV and direct reports. A public feed alone is not complete coverage.",
      options: [
        ["Yes — multiple sources with an assigned owner", "yes"],
        ["Partly — sources exist but review is irregular", "partial"],
        ["No — we rely on ad hoc discovery", "no"]
      ],
      gap: "Define monitored sources, review frequency, ownership, failure alerts and a way to record when each source was last checked."
    },
    {
      title: "Can a qualified reviewer determine whether a signal affects your shipped product?",
      help: "A package match is only a lead. Product impact, affected versions, exploit evidence and uncertainty need investigation.",
      options: [
        ["Yes — documented technical triage and reviewer", "yes"],
        ["Partly — expertise or evidence is inconsistent", "partial"],
        ["No — alerts are not reliably assessed", "no"]
      ],
      gap: "Create a reviewer-led triage record covering component/version match, product context, affected range, exploit evidence, applicability, uncertainty and decision rationale."
    },
    {
      title: "Do you record when the manufacturer first becomes aware of a potential reportable event?",
      help: "The awareness timestamp drives the initial reporting clock. Preserve the source, time zone, person receiving it and escalation trail.",
      options: [
        ["Yes — timestamp, source and owner are recorded", "yes"],
        ["Partly — timestamps are scattered across tools", "partial"],
        ["No — there is no reliable awareness record", "no"]
      ],
      gap: "Introduce one incident intake record with a normalized timestamp, time zone, original source, recipient, product link and auditable change history."
    },
    {
      title: "Are primary and backup decision-makers named and reachable when an alert arrives?",
      help: "Include engineering, product security, management, communications and the person authorized to approve the manufacturer's actions.",
      options: [
        ["Yes — primary, backup and escalation path are tested", "yes"],
        ["Partly — roles exist but availability is untested", "partial"],
        ["No — responsibility is unclear or person-dependent", "no"]
      ],
      gap: "Name primary and backup owners, define escalation channels and acknowledgement expectations, and rehearse handover outside normal working hours."
    },
    {
      title: "Has your team rehearsed the distinct Article 14 reporting milestones?",
      help: "Early warning: 24 hours. Main notification: 72 hours. Final report: 14 days after a corrective/mitigating measure for an actively exploited vulnerability; one month after the 72-hour notification for a severe incident.",
      options: [
        ["Yes — both event paths have been rehearsed", "yes"],
        ["Partly — timelines are known but not exercised", "partial"],
        ["No — we do not have a tested reporting workflow", "no"]
      ],
      gap: "Run separate tabletop scenarios for an actively exploited vulnerability and a severe incident. Test the 24-hour and 72-hour stages and each event type's distinct final-report trigger."
    }
  ];

  const body = document.getElementById("assess-body");
  const stepLabel = document.getElementById("assess-step");
  const progress = document.getElementById("assess-progress");
  const back = document.getElementById("assess-back");
  const answers = [];
  let step = 0;

  document.getElementById("year").textContent = new Date().getFullYear();

  function renderQuestion() {
    const q = questions[step];
    stepLabel.textContent = "QUESTION " + (step + 1) + " OF " + questions.length;
    progress.style.width = ((step + 1) / questions.length * 100) + "%";
    back.disabled = step === 0;
    back.textContent = "← Back";
    body.replaceChildren();

    const title = document.createElement("h2");
    title.className = "assess-q";
    title.textContent = q.title;
    const help = document.createElement("p");
    help.className = "assess-help";
    help.textContent = q.help;
    const options = document.createElement("div");
    options.className = "assess-options";

    q.options.forEach(([label, value]) => {
      const button = document.createElement("button");
      button.type = "button";
      button.textContent = label;
      button.addEventListener("click", () => {
        answers[step] = value;
        step += 1;
        if (step === questions.length) renderReport();
        else renderQuestion();
      });
      options.append(button);
    });

    body.append(title, help, options);
  }

  function renderReport() {
    const score = answers.reduce((sum, answer) => sum + (answer === "yes" ? 0 : answer === "partial" ? 1 : 2), 0);
    const gaps = questions.filter((q, i) => answers[i] !== "yes").map((q, i) => {
      const originalIndex = questions.indexOf(q);
      return { severity: answers[originalIndex] === "no" ? "Priority gap" : "Improvement needed", text: q.gap };
    });

    let label, summary;
    if (score <= 3) {
      label = "Few process gaps identified";
      summary = "Your answers indicate that several core workflow elements are in place. Validate them with a realistic exercise; this self-check cannot verify implementation or legal compliance.";
    } else if (score <= 7) {
      label = "Material operational gaps";
      summary = "Your answers indicate weak points that could slow product-impact assessment, escalation or preparation of reporting information. Prioritize the gaps below and test the process with a tabletop exercise.";
    } else {
      label = "Significant operational gaps";
      summary = "Your answers indicate that the reporting workflow may depend on ad hoc knowledge or incomplete records. Assign accountable owners and establish a tested process before relying on it during an incident.";
    }

    stepLabel.textContent = "YOUR RESULT";
    progress.style.width = "100%";
    back.disabled = false;
    back.textContent = "↺ Restart";
    body.replaceChildren();

    const report = document.createElement("div");
    report.className = "report";
    const meta = document.createElement("div");
    meta.className = "report-meta";
    meta.textContent = "PRIVATE BROWSER-ONLY RESULT · " + new Date().toLocaleDateString();
    const heading = document.createElement("h2");
    heading.textContent = label;
    const desc = document.createElement("p");
    desc.textContent = summary;
    const scoreBox = document.createElement("div");
    scoreBox.className = "report-score";
    scoreBox.textContent = "Observed process gaps: " + score + " / 12";
    const note = document.createElement("p");
    note.textContent = "This is a directional process check, not a compliance score. It does not determine whether a product is in scope, whether an event is reportable, or whether your organization meets the law.";
    const listTitle = document.createElement("p");
    listTitle.innerHTML = "<strong>Recommended next actions</strong>";
    const list = document.createElement("ol");
    list.className = "report-list";

    if (!gaps.length) {
      const item = document.createElement("li");
      item.textContent = "Run a timed tabletop exercise using a synthetic actively exploited vulnerability and a separate severe-incident scenario. Verify evidence, decision ownership and handoffs.";
      list.append(item);
    } else {
      gaps.forEach(gap => {
        const item = document.createElement("li");
        const strong = document.createElement("strong");
        strong.textContent = gap.severity + ": ";
        item.append(strong, document.createTextNode(gap.text));
        list.append(item);
      });
    }

    const clock = document.createElement("p");
    clock.textContent = "Milestone reminder: 24-hour early warning and 72-hour notification. The final-report deadline is event-specific: 14 days after a corrective or mitigating measure becomes available for an actively exploited vulnerability; one month after the 72-hour notification for a severe incident.";
    const disclaimer = document.createElement("p");
    disclaimer.className = "report-disclaimer";
    disclaimer.textContent = "The manufacturer remains responsible for legal scope, reportability decisions and submission through ENISA's CRA Single Reporting Platform. This assessment is not legal advice, certification, incident response or a guarantee that a deadline will be met. No answers are uploaded or stored by this page.";
    const actions = document.createElement("div");
    actions.className = "report-actions";
    const print = document.createElement("button");
    print.type = "button";
    print.textContent = "Print / save report";
    print.addEventListener("click", () => window.print());
    const contact = document.createElement("a");
    contact.href = "index.html#contact";
    contact.textContent = "Discuss a paid readiness drill ↗";
    actions.append(print, contact);

    report.append(meta, heading, desc, scoreBox, note, listTitle, list, clock, disclaimer, actions);
    body.append(report);
  }

  back.addEventListener("click", () => {
    if (step === questions.length) {
      step = 0;
      answers.length = 0;
      renderQuestion();
      return;
    }
    if (step > 0) {
      step -= 1;
      answers.length = step;
      renderQuestion();
    }
  });

  renderQuestion();
})();