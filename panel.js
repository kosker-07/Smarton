(() => {
  "use strict";
  const data = JSON.parse(document.getElementById("pilot-data").textContent);
  const $ = id => document.getElementById(id);
  const network = Object.keys(data.results).length === 0;
  const names = {access:"Access", metrics:"Channel data", strategy:"Strategy", review:"A15 review", budget:"Budget"};
  const statuses = {
    ALLOW:"Allowed", READY:"Ready", GPT_DRAFT:"Draft", A15_PASS:"Passed",
    DENY:"Denied", RECONNECT:"Reconnect", UNKNOWN:"Unknown", STALE:"Stale",
    UNAVAILABLE:"Unavailable", REJECTED:"Rejected", UNVERIFIED:"Unverified", BLOCK:"Blocked"
  };
  const reasons = {
    organic:"The draft is ready for comparison. Publishing stays off.",
    fallback:"The backup route produced a draft after the first route did not send.",
    access:"The simulated viewer did not meet the MFA requirement. No data was read.",
    expired:"The Google Play grant expired. Reconnect before using channel data.",
    unknown:"The model response is unknown. No retry was attempted.",
    rejected:"The reviewer rejected an unsupported guarantee. No budget was reserved.",
    ads:"The request exceeded the $0.00 advertising cap."
  };
  const dollars = cents => `$${(cents/100).toFixed(2)}`;
  const el = (tag, text) => {
    const node = document.createElement(tag);
    node.textContent = text;
    return node;
  };
  const line = (target, label, value) => {
    const div = el("div", label);
    div.className = "line";
    div.append(el("span", value));
    $(target).append(div);
  };
  let current = null;
  for (const [key, title] of Object.entries(data.cases)) {
    $("case").add(new Option(title, key));
  }
  for (const [worker, [sha]] of Object.entries(data.versions)) {
    const li = el("li",worker);
    li.append(el("code",sha));
    $("versions").append(li);
  }
  function clear() {
    current = null;
    $("export").disabled = true;
    for (const id of ["outcome","proposal","basis","drafts","route","reason","steps","sources","period","connection","money","entries","summary"]) {
      $(id).replaceChildren();
    }
    $("outcome").removeAttribute("data-tone");
  }
  function render(run) {
    clear();
    const ready = run.status === "DRY_RUN_READY";
    const tone = ready ? "pass" : "stop";
    $("outcome").dataset.tone = tone;
    $("outcome").textContent = ready ? "Dry run ready" : "Simulation stopped";
    $("proposal").textContent = run.proposal ? run.proposal.copy : "No strategy was drafted.";
    const evidence = run.metrics.find(row => row.key === run.proposal?.source);
    $("basis").textContent = evidence
      ? `${evidence.name} recorded ${evidence.value} ${evidence.metric.toLowerCase()} in this sample. One day cannot establish a trend.`
      : "A draft requires verified access, fresh metrics and a valid model response.";
    if (run.decisions.review === "A15_PASS") {
      run.proposal.variants.forEach((text, index) => {
        const row = el("div","");
        row.append(el("b",index ? "B" : "A"),el("div",text));
        $("drafts").append(row);
      });
    }
    $("route").textContent = run.routes.length ? "Simulated routes: " + run.routes.join(" → ") : "Model not called";
    for (const [key, name] of Object.entries(names)) {
      const value = run.decisions[key];
      const item = el("li",name);
      const badge = el("span",value ? (statuses[value] || value) : "Not reached");
      if (value) badge.dataset.tone = ["ALLOW","READY","GPT_DRAFT","A15_PASS"].includes(value) ? "pass" : "stop";
      item.append(badge);
      $("steps").append(item);
    }
    $("reason").textContent = run.decisions.review==="UNVERIFIED"
      ? "The reviewer could not verify this draft. The process stopped."
      : reasons[run.scenario];
    $("connection").textContent = run.workflow.connection;
    $("period").textContent = run.metrics.length
      ? `Sample day: ${run.metrics[0].date} · Snapshot: ${run.metrics[0].asOf.replace("T"," ").replace("Z"," UTC")}`
      : "Channel metrics are unavailable for this scenario.";
    for (const row of run.metrics) {
      const li = el("li","");
      const channel = el("div",row.name);
      channel.append(el("small",row.metric));
      li.append(channel,el("span",String(row.value)));
      $("sources").append(li);
    }
    $("summary").textContent = run.budget
      ? "USD · Simulated ledger for this run only. No verified revenue is available."
      : "The simulation stopped before the budget check.";
    if (run.budget) {
      const {operating,ads} = run.budget.balances;
      line("money","Operating cost",`${dollars(operating.settled)} / ${dollars(operating.cap)}`);
      line("money","Ad spend",`${dollars(ads.settled)} / ${dollars(ads.cap)}`);
      for (const entry of run.budget.entries) {
        const label = {RESERVE:"Reserved",SETTLE:"Settled",limit:"Denied: over limit"}[entry.reason] || entry.reason;
        line("entries",`${label} · ${entry.kind}`,dollars(entry.cents));
      }
    } else {
      $("entries").textContent = "No ledger entries.";
    }
    line("money","External actions", String(run.externalActions.length));
    current = run;
    $("export").disabled = false;
  }
  $("mode").textContent = network
    ? "Local engine · Synthetic inputs and a separate rules-based reviewer."
    : "Offline edition · Replay results generated by the local engine.";
  $("run").textContent = network ? "Run simulation" : "Replay simulation";
  let ticket = 0;
  async function run() {
    const request = ++ticket;
    const scenario = $("case").value;
    $("run").setAttribute("aria-busy","true");
    clear();
    $("outcome").textContent = "Reading scenario…";
    try {
      let result;
      if (network) {
        const reply = await fetch("/api/preview/" + encodeURIComponent(scenario),
          {cache:"no-store", signal:AbortSignal.timeout?.(8000)});
        if (!reply.ok) throw new Error();
        result = await reply.json();
      } else {
        result = data.results[scenario];
      }
      if (request !== ticket) return;
      if (result?.scenario !== scenario || result?.simulation !== true) throw new Error();
      render(result);
    } catch {
      if (request !== ticket) return;
      clear();
      $("outcome").textContent = "No result";
      $("reason").textContent = "The local engine did not return a valid result. Try again.";
    } finally {
      if (request === ticket) $("run").removeAttribute("aria-busy");
    }
  }
  $("case").addEventListener("change",run);
  $("run").addEventListener("click",run);
  $("export").addEventListener("click",() => {
    if (!current) return;
    const payload = JSON.stringify({result:current, sources:data.versions},null,2);
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([payload],{type:"application/json"}));
    link.download = `SMARTon-${current.scenario}.json`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1500);
  });
  function syncNav(){
    for (const a of document.querySelectorAll("nav a")) {
      if (a.hash === (location.hash || "#strategy")) a.setAttribute("aria-current","location");
      else a.removeAttribute("aria-current");
    }
  }
  addEventListener("hashchange",syncNav);
  syncNav();
  run();
})();
