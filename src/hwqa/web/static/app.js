(function () {
  "use strict";

  const csrfToken = document.querySelector('meta[name="hwqa-csrf"]')?.content || "";
  const el = (id) => document.getElementById(id);

  let lastQuestion = "";
  let currentEvidence = [];

  function makeNode(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function fmtGiB(bytesVal) {
    if (!bytesVal || typeof bytesVal !== "number") return "--";
    const gib = bytesVal / 1024 ** 3;
    const gb = bytesVal / 1000 ** 3;
    const gStr = Math.abs(gib - Math.round(gib)) < 0.05 ? String(Math.round(gib)) : gib.toFixed(2);
    return `${gStr} GiB (${gb.toFixed(1)} GB)`;
  }

  async function apiGet(path) {
    const res = await fetch(path, { headers: { Accept: "application/json" } });
    if (!res.ok) throw new Error(await res.text());
    return res.json();
  }

  async function apiPost(path, body) {
    const res = await fetch(path, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-HWQA-Token": csrfToken,
      },
      body: JSON.stringify(body || {}),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    return data;
  }

  function renderStateControls(state) {
    const profileSel = el("profileSelect");
    clearNode(profileSel);
    if (state.is_live_linux_supported) {
      profileSel.appendChild(makeNode("option", "", "live-linux"));
    }
    for (const p of state.available_profiles || []) {
      profileSel.appendChild(makeNode("option", "", p));
    }
    profileSel.value = state.active_profile;

    el("providerSelect").value = state.provider === "none" ? "mock" : state.provider;

    const pill = el("privacyBadge");
    const privText = el("privacyText");
    if (state.privacy_mode === "remote_redacted") {
      pill.className = "privacy-chip chip-remote";
      privText.textContent = `REMOTE_REDACTED · ${state.model}`;
    } else {
      pill.className = "privacy-chip chip-safe";
      privText.textContent = `LOCAL_STRICT · ${state.model}`;
    }

    el("modalProvider").value = state.provider === "none" ? "mock" : state.provider;
    el("modalModel").value = state.model || "";
    el("modalBaseUrl").value = state.base_url || "";
    el("modalElevation").value = state.elevation_policy || "ask";
    el("modalAllowRemote").checked = Boolean(state.allow_remote);
    el("modalCitations").checked = Boolean(state.show_citations);

    currentEvidence = state.evidence || [];
    el("evidenceCount").textContent = String(currentEvidence.length);
    renderEvidenceTable();
    renderRedactionAudit(state.redaction_audit || []);
  }

  function renderTelemetry(payload) {
    const snap = payload.snapshot || {};
    const caps = snap.get_system_capabilities?.structured_data || {};
    const plat = snap.inspect_platform_and_firmware?.structured_data || {};
    const mem = snap.inspect_memory_topology?.structured_data || {};
    const cpu = snap.inspect_cpu_and_cache?.structured_data || {};
    const stor = snap.inspect_storage_devices?.structured_data || {};
    const gpu = snap.inspect_pci_and_gpu?.structured_data || {};
    const pwr = snap.inspect_power_and_thermals?.structured_data || {};
    const net = snap.inspect_network_hardware?.structured_data || {};

    // Identity
    el("archBadge").textContent = caps.architecture || "--";
    const modelName = plat.product_name || plat.board_name || plat.device_tree_model || payload.profile;
    el("systemModel").textContent = `${plat.board_vendor || ""} ${modelName}`.trim();
    el("systemOsKernel").textContent = `${caps.os_name || "Linux"} · ${caps.kernel_release || "--"}`;
    const sysTags = el("systemBadges");
    clearNode(sysTags);
    if (plat.boot_mode && plat.boot_mode !== "unknown") {
      sysTags.appendChild(makeNode("span", "tag-chip", `boot:${plat.boot_mode}`));
    }
    if (caps.virtualization && caps.virtualization !== "none") {
      sysTags.appendChild(makeNode("span", "tag-chip", `virt:${caps.virtualization}`));
    }
    if (caps.lockdown_mode) {
      sysTags.appendChild(makeNode("span", "tag-chip", `lockdown:${caps.lockdown_mode}`));
    }
    if (plat.tpm_present) {
      sysTags.appendChild(makeNode("span", "tag-chip", `TPM ${plat.tpm_version || "present"}`));
    }

    // Memory ring + slots
    const phys = mem.physical_installed_bytes;
    const usable = mem.os_usable_bytes;
    el("memSummary").textContent = phys ? fmtGiB(phys) : fmtGiB(usable);
    const pct = phys && usable ? Math.min(100, Math.max(8, Math.round((usable / phys) * 100))) : 100;
    const circumference = 2 * Math.PI * 18;
    const arc = el("memRingArc");
    if (arc) {
      arc.style.strokeDashoffset = String(circumference * (1 - pct / 100));
    }
    const subParts = [];
    if (usable) subParts.push(`Usable ${fmtGiB(usable)}`);
    if (mem.reserved_hardware_bytes) subParts.push(`UMA ${fmtGiB(mem.reserved_hardware_bytes)}`);
    el("memSubtext").textContent = subParts.join(" · ") || "Meminfo unavailable";

    const vPill = el("memVerdict");
    const upg = mem.upgradability;
    if (upg === "upgradable" || upg === "hybrid_soldered_plus_slot") {
      vPill.className = "verdict-pill verdict-ok";
      vPill.textContent = mem.recommended_max_addition_bytes
        ? `+${fmtGiB(mem.recommended_max_addition_bytes)}`
        : "Upgradable";
    } else if (upg === "soldered_not_upgradable" || upg === "virtualized_guest") {
      vPill.className = "verdict-pill verdict-bad";
      vPill.textContent = upg === "soldered_not_upgradable" ? "Soldered" : "Virtualized";
    } else {
      vPill.className = "verdict-pill verdict-warn";
      vPill.textContent = upg === "unknown_needs_privilege" ? "Needs Elevation" : String(upg || "--");
    }

    const slotsGrid = el("memSlotsGrid");
    clearNode(slotsGrid);
    for (const s of mem.slots || []) {
      const cls = !s.populated ? "slot-box empty" : s.soldered_indicator ? "slot-box soldered" : "slot-box";
      const box = makeNode("div", cls);
      const sz = s.populated ? fmtGiB(s.size_bytes) : "Empty Slot";
      box.appendChild(makeNode("div", "", `${s.locator}: ${sz}`));
      const detail = [s.memory_type, s.form_factor, s.configured_speed_mts ? `${s.configured_speed_mts} MT/s` : null]
        .filter(Boolean)
        .join(" · ");
      if (detail) box.appendChild(makeNode("div", "slot-sub", detail));
      slotsGrid.appendChild(box);
    }

    // CPU
    el("cpuModel").textContent = cpu.model_name || "Unknown CPU";
    el("cpuCoreRatio").textContent =
      cpu.physical_cores != null ? `${cpu.physical_cores}C / ${cpu.logical_threads || "?"}T` : "--";
    const cpuTags = el("cpuTags");
    clearNode(cpuTags);
    if (cpu.p_cores != null || cpu.e_cores != null) {
      cpuTags.appendChild(makeNode("span", "tag-chip", `${cpu.p_cores || 0}P / ${cpu.e_cores || 0}E`));
    }
    if (cpu.l3_bytes) {
      cpuTags.appendChild(makeNode("span", "tag-chip", `L3 ${Math.round(cpu.l3_bytes / (1024 * 1024))} MiB`));
    }
    if (cpu.cgroup_cpu_quota_cores) {
      cpuTags.appendChild(makeNode("span", "tag-chip", `cgroup ${cpu.cgroup_cpu_quota_cores} cores`));
    }

    // Storage & Lineage
    const disks = (stor.devices || []).filter((d) => d.node_type === "disk");
    el("storageBadge").textContent = `${disks.length} disk${disks.length === 1 ? "" : "s"}`;
    const storList = el("storageList");
    clearNode(storList);
    for (const d of disks) {
      const item = makeNode("div", "mini-item");
      const top = makeNode("div", "mini-item-top");
      top.appendChild(makeNode("span", "", `${d.name} (${String(d.media_kind || "").toUpperCase()})`));
      top.appendChild(makeNode("span", "", fmtGiB(d.size_bytes)));
      item.appendChild(top);
      const subParts2 = [d.model, d.pcie_max_link ? `PCIe ${d.pcie_max_link}` : null].filter(Boolean);
      if (subParts2.length) item.appendChild(makeNode("div", "mini-item-sub", subParts2.join(" · ")));
      storList.appendChild(item);
    }
    const linBox = el("lineageBox");
    clearNode(linBox);
    const lineage = stor.root_mount_lineage || [];
    if (lineage.length) {
      linBox.appendChild(makeNode("span", "tag-chip", stor.root_is_encrypted ? "LUKS /:" : "/:"));
      lineage.forEach((nodeName, idx) => {
        linBox.appendChild(makeNode("span", "lineage-node", nodeName));
        if (idx < lineage.length - 1) linBox.appendChild(makeNode("span", "lineage-arrow", "→"));
      });
    }

    // GPUs
    const gpus = gpu.gpus || [];
    el("gpuCountBadge").textContent = `${gpus.length} GPU${gpus.length === 1 ? "" : "s"}`;
    const gpuList = el("gpuList");
    clearNode(gpuList);
    for (const g of gpus) {
      const item = makeNode("div", "mini-item");
      const top = makeNode("div", "mini-item-top");
      top.appendChild(makeNode("span", "", g.model_name || g.bdf));
      top.appendChild(makeNode("span", "tag-chip", g.role));
      item.appendChild(top);
      const sub = [
        g.driver ? `drv:${g.driver}` : null,
        g.vram_total_bytes ? `VRAM ${fmtGiB(g.vram_total_bytes)}` : null,
        g.gtt_shared_bytes ? `GTT ${fmtGiB(g.gtt_shared_bytes)}` : null,
        g.runtime_pm_status ? `PM:${g.runtime_pm_status}` : null,
      ]
        .filter(Boolean)
        .join(" · ");
      if (sub) item.appendChild(makeNode("div", "mini-item-sub", sub));
      gpuList.appendChild(item);
    }

    // Power, Thermals & Network
    const therms = pwr.thermals || [];
    el("thermalBadge").textContent = therms.length ? `${therms[0].temp_celsius}°C` : "No sensors";
    const pnList = el("powerNetList");
    clearNode(pnList);
    for (const b of pwr.batteries || []) {
      const item = makeNode("div", "mini-item");
      item.appendChild(makeNode("div", "mini-item-top", `${b.name}: ${b.health_pct ?? "--"}% health`));
      item.appendChild(makeNode("div", "mini-item-sub", `${b.status || "--"} · ${b.cycle_count ?? "--"} cycles`));
      pnList.appendChild(item);
    }
    for (const ad of net.adapters || []) {
      const item = makeNode("div", "mini-item");
      item.appendChild(makeNode("div", "mini-item-top", `${ad.interface} (${ad.kind})`));
      item.appendChild(
        makeNode("div", "mini-item-sub", `drv:${ad.driver || "--"} · state:${ad.operstate || "--"}`)
      );
      pnList.appendChild(item);
    }

    // Unobservables
    const unobsList = el("unobservableList");
    clearNode(unobsList);
    for (const u of payload.unobservables || []) {
      const item = makeNode("div", "mini-item");
      item.appendChild(makeNode("div", "mini-item-top", u.topic));
      item.appendChild(makeNode("div", "mini-item-sub", u.description));
      unobsList.appendChild(item);
    }

    renderStateControls(payload.state);
  }

  function renderEvidenceTable() {
    const tbody = el("evidenceTableBody");
    clearNode(tbody);
    const query = (el("evidenceFilter").value || "").trim().toLowerCase();
    for (const f of currentEvidence) {
      const valStr = f.sensitive ? "[sensitive / masked]" : `${f.value}${f.unit ? " " + f.unit : ""}`;
      const hay = `${f.fact_id} ${f.label} ${valStr} ${f.source}`.toLowerCase();
      if (query && !hay.includes(query)) continue;
      const tr = document.createElement("tr");
      tr.appendChild(makeNode("td", "soft-mono", f.fact_id));
      tr.appendChild(makeNode("td", "", f.label));
      tr.appendChild(makeNode("td", "", valStr));
      tr.appendChild(makeNode("td", "", f.confidence));
      tr.appendChild(makeNode("td", "", f.source));
      tr.appendChild(makeNode("td", "", `T${f.privilege_tier} · ${f.volatility}`));
      tbody.appendChild(tr);
    }
  }

  function renderRedactionAudit(entries) {
    const list = el("redactionList");
    clearNode(list);
    if (!entries.length) {
      list.appendChild(makeNode("div", "mini-item", "No sensitive tokens scrubbed yet in this session."));
      return;
    }
    for (const e of entries) {
      const item = makeNode("div", "mini-item");
      item.appendChild(makeNode("div", "mini-item-top", `${e.token} (${e.kind})`));
      item.appendChild(makeNode("div", "mini-item-sub", `Mode: ${e.mode}`));
      list.appendChild(item);
    }
  }

  function appendChatMessage(role, text, meta) {
    const thread = el("threadAnchor");
    const card = makeNode("div", `msg-card ${role === "user" ? "msg-user" : "msg-assistant"}`);

    if (role === "assistant") {
      const head = makeNode("div", "msg-head");
      head.appendChild(makeNode("span", "msg-sender", "HWQA ASSISTANT"));
      if (meta) {
        const badge = makeNode(
          "span",
          meta.verification_passed ? "verdict-pill verdict-ok" : "verdict-pill verdict-warn",
          meta.verification_passed
            ? meta.repair_attempted
              ? "Verified · Repaired"
              : "Symbolic Verifier: Grounded ✓"
            : "Fallback Guardrail Applied"
        );
        head.appendChild(badge);
      }
      card.appendChild(head);
    }

    card.appendChild(makeNode("div", "msg-body", text));

    if (role === "assistant" && meta) {
      const tools = meta.tools_called || [];
      const srcs = meta.sources || [];
      if (tools.length || srcs.length || (meta.injection_alerts || []).length) {
        const details = document.createElement("details");
        details.className = "trace-disclosure";
        const summaryText = `Verified via ${tools.length} probe${tools.length === 1 ? "" : "s"} · ${srcs.length} source${srcs.length === 1 ? "" : "s"}`;
        details.appendChild(makeNode("summary", "", summaryText));
        const chips = makeNode("div", "trace-chips");
        for (const t of tools) chips.appendChild(makeNode("span", "tag-chip", `tool:${t}`));
        for (const s of srcs) chips.appendChild(makeNode("span", "tag-chip", `src:${s}`));
        if ((meta.injection_alerts || []).length) {
          chips.appendChild(makeNode("span", "verdict-pill verdict-bad", "Prompt injection quarantined"));
        }
        details.appendChild(chips);
        card.appendChild(details);
      }
    }

    thread.appendChild(card);
    const scroller = el("chatMessages");
    scroller.scrollTop = scroller.scrollHeight;
  }

  async function sendQuestion(questionText) {
    const q = questionText.trim();
    if (!q) return;
    lastQuestion = q;
    appendChatMessage("user", q);
    el("chatInput").value = "";
    el("sendBtn").disabled = true;
    el("elevationBanner").classList.add("hidden");

    try {
      const res = await apiPost("/api/chat", { message: q });
      appendChatMessage("assistant", res.answer, res);
      if (res.state) renderStateControls(res.state);
      if ((res.elevation_needs || []).length) {
        el("elevationReason").textContent = res.elevation_needs[0].reason;
        el("elevationBanner").classList.remove("hidden");
      }
    } catch (err) {
      appendChatMessage("assistant", `Error: ${err.message}`, { verification_passed: false });
    } finally {
      el("sendBtn").disabled = false;
      el("chatInput").focus();
    }
  }

  async function reloadInspection() {
    const data = await apiGet("/api/inspect");
    renderTelemetry(data);
  }

  document.querySelectorAll(".seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".seg-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      el(btn.dataset.tab).classList.add("active");
    });
  });

  document.querySelectorAll(".telemetry-rail .interactive-card[data-prompt]").forEach((panel) => {
    panel.addEventListener("click", () => {
      document.querySelector('.seg-btn[data-tab="chatTab"]').click();
      sendQuestion(panel.dataset.prompt);
    });
  });

  document.querySelectorAll(".chip-btn").forEach((chip) => {
    chip.addEventListener("click", () => sendQuestion(chip.dataset.q));
  });

  el("chatForm").addEventListener("submit", (e) => {
    e.preventDefault();
    sendQuestion(el("chatInput").value);
  });

  el("profileSelect").addEventListener("change", async (e) => {
    await apiPost("/api/config", { profile: e.target.value });
    await reloadInspection();
  });

  el("providerSelect").addEventListener("change", async (e) => {
    const prov = e.target.value;
    if (prov === "gemini") {
      el("settingsModal").showModal();
      el("modalProvider").value = "gemini";
      el("modalAllowRemote").checked = true;
      el("modalModel").value = "gemini-3.8-flash";
      el("modalBaseUrl").value = "https://generativelanguage.googleapis.com/v1beta/openai";
      return;
    }
    try {
      const res = await apiPost("/api/config", { provider: prov, allow_remote: false });
      renderStateControls(res.state);
    } catch (err) {
      appendChatMessage("assistant", `Config switch failed: ${err.message}`);
    }
  });

  el("refreshBtn").addEventListener("click", async () => {
    const data = await apiPost("/api/refresh", {});
    await reloadInspection();
    if (data.state) renderStateControls(data.state);
  });

  el("exportBtn").addEventListener("click", () => {
    window.open("/api/export?fmt=markdown", "_blank");
  });

  el("settingsBtn").addEventListener("click", () => el("settingsModal").showModal());
  el("closeModalBtn").addEventListener("click", () => el("settingsModal").close());

  el("settingsForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    el("modalError").textContent = "";
    try {
      const payload = {
        provider: el("modalProvider").value,
        model: el("modalModel").value,
        base_url: el("modalBaseUrl").value,
        elevation_policy: el("modalElevation").value,
        allow_remote: el("modalAllowRemote").checked,
        show_citations: el("modalCitations").checked,
      };
      const keyVal = el("modalApiKey").value.trim();
      if (keyVal) payload.api_key = keyVal;
      const res = await apiPost("/api/config", payload);
      renderStateControls(res.state);
      el("modalApiKey").value = "";
      el("settingsModal").close();
    } catch (err) {
      el("modalError").textContent = err.message;
    }
  });

  el("elevAllowBtn").addEventListener("click", async () => {
    await apiPost("/api/config", { elevation_policy: "auto" });
    el("elevationBanner").classList.add("hidden");
    if (lastQuestion) await sendQuestion(lastQuestion);
  });

  el("elevDismissBtn").addEventListener("click", () => {
    el("elevationBanner").classList.add("hidden");
  });

  el("evidenceFilter").addEventListener("input", renderEvidenceTable);

  el("runEvalBtn").addEventListener("click", async () => {
    const btn = el("runEvalBtn");
    btn.disabled = true;
    btn.textContent = "Running...";
    try {
      const report = await apiPost("/api/eval", {});
      const summary = el("evalSummary");
      summary.classList.remove("hidden");
      summary.textContent = `Passed ${report.passed} / ${report.total} cases (${Math.round(report.pass_rate * 100)}%) across 6 Virtual Laptop profiles`;
      const grid = el("evalResults");
      clearNode(grid);
      for (const r of report.results || []) {
        const card = makeNode("div", "eval-card");
        const top = makeNode("div", "mini-item-top");
        top.appendChild(makeNode("span", "", r.case_id));
        top.appendChild(
          makeNode("span", r.passed ? "verdict-pill verdict-ok" : "verdict-pill verdict-bad", r.passed ? "PASS" : "FAIL")
        );
        card.appendChild(top);
        card.appendChild(makeNode("div", "mini-item-sub", `${r.latency_ms} ms · ${(r.tools_called || []).join(", ")}`));
        card.appendChild(makeNode("div", "metric-caption", r.answer_preview));
        grid.appendChild(card);
      }
    } finally {
      btn.disabled = false;
      btn.textContent = "Run 8-Case Suite";
    }
  });

  reloadInspection().catch((err) => {
    el("systemModel").textContent = `Failed to load telemetry: ${err.message}`;
  });
})();
