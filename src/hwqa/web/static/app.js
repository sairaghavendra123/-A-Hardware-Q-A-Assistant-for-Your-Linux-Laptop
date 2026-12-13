(function () {
  "use strict";

  const csrfToken = document.querySelector('meta[name="hwqa-csrf"]')?.content || "";
  const el = (id) => document.getElementById(id);

  let lastQuestion = "";
  let currentEvidence = [];
  let currentSnapshot = null;
  let liveEnabled = true;
  let isLiveHost = true;
  let isCloudHosted = false;
  let liveTimer = null;
  let livePollMs = 3000;
  const loadHistory = [];

  function makeNode(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function showToast(message) {
    const stack = el("toastStack");
    if (!stack) return;
    const item = makeNode("div", "toast-item", message);
    stack.appendChild(item);
    setTimeout(() => {
      item.classList.add("toast-leave");
      setTimeout(() => item.remove(), 250);
    }, 2600);
  }

  function flashValue(node) {
    if (!node) return;
    node.classList.remove("metric-flash");
    void node.offsetWidth;
    node.classList.add("metric-flash");
  }

  function fmtGiB(bytesVal) {
    if (!bytesVal || typeof bytesVal !== "number") return "--";
    const gib = bytesVal / 1024 ** 3;
    const gb = bytesVal / 1000 ** 3;
    const gStr = Math.abs(gib - Math.round(gib)) < 0.05 ? String(Math.round(gib)) : gib.toFixed(2);
    return `${gStr} GiB (${gb.toFixed(1)} GB)`;
  }

  function fmtShortGiB(bytesVal) {
    if (bytesVal == null || typeof bytesVal !== "number") return "--";
    const gib = bytesVal / 1024 ** 3;
    return `${gib >= 10 ? gib.toFixed(1) : gib.toFixed(2)} GiB`;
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

  function applyTheme(theme) {
    const next = theme === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", next);
    try {
      localStorage.setItem("hwqa-theme", next);
    } catch (_) {
      /* ignore storage blocks */
    }
    const sun = el("themeIconSun");
    const moon = el("themeIconMoon");
    if (sun && moon) {
      sun.classList.toggle("hidden", next === "dark");
      moon.classList.toggle("hidden", next !== "dark");
    }
  }

  function initTheme() {
    let saved = "light";
    try {
      saved = localStorage.getItem("hwqa-theme") || "light";
    } catch (_) {
      saved = "light";
    }
    applyTheme(saved);
  }

  function updateTabGlider() {
    const glider = el("tabGlider");
    const activeBtn = document.querySelector(".seg-btn.active");
    if (!glider || !activeBtn) return;
    glider.style.width = `${activeBtn.offsetWidth}px`;
    glider.style.transform = `translateX(${activeBtn.offsetLeft}px)`;
  }

  function updateLiveBadge() {
    const pill = el("liveToggleBtn");
    const txt = el("liveToggleText");
    if (!pill || !txt) return;
    if (!isLiveHost) {
      pill.className = "live-pill live-paused";
      txt.textContent = "SNAPSHOT";
      pill.title = "Viewing static Virtual Laptop fixture profile";
      return;
    }
    if (liveEnabled) {
      pill.className = "live-pill live-on";
      txt.textContent = isCloudHosted ? "CLOUD · 15s" : "LIVE · 3s";
      pill.title = isCloudHosted
        ? "Streaming cloud Linux container telemetry every 15s (click to pause)"
        : "Streaming real machine telemetry every 3s (click to pause)";
    } else {
      pill.className = "live-pill live-paused";
      txt.textContent = "PAUSED";
      pill.title = "Live telemetry paused (click to resume)";
    }
  }

  function renderSparkline(svgEl, values) {
    if (!svgEl) return;
    clearNode(svgEl);
    if (!values.length) return;
    const ns = "http://www.w3.org/2000/svg";
    const w = 220;
    const h = 30;
    const maxV = Math.max(1.5, ...values) * 1.15;
    const minV = 0;

    const pts = values.map((v, idx) => {
      const x = values.length === 1 ? w : (idx / (values.length - 1)) * w;
      const y = h - 3 - ((v - minV) / (maxV - minV)) * (h - 6);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    });

    const area = document.createElementNS(ns, "polygon");
    area.setAttribute("points", `0,${h} ${pts.join(" ")} ${w},${h}`);
    area.setAttribute("fill", "currentColor");
    area.setAttribute("opacity", "0.12");
    svgEl.style.color = "var(--accent)";
    svgEl.appendChild(area);

    const line = document.createElementNS(ns, "polyline");
    line.setAttribute("points", pts.join(" "));
    line.setAttribute("fill", "none");
    line.setAttribute("stroke", "currentColor");
    line.setAttribute("stroke-width", "1.8");
    line.setAttribute("stroke-linecap", "round");
    line.setAttribute("stroke-linejoin", "round");
    svgEl.appendChild(line);

    const lastPt = pts[pts.length - 1].split(",");
    const dot = document.createElementNS(ns, "circle");
    dot.setAttribute("cx", lastPt[0]);
    dot.setAttribute("cy", lastPt[1]);
    dot.setAttribute("r", "2.6");
    dot.setAttribute("fill", "var(--emerald)");
    svgEl.appendChild(dot);
  }

  function renderMemorySection(mem, animateFlash) {
    const phys = mem.physical_installed_bytes;
    const usable = mem.os_usable_bytes;
    const avail = mem.os_available_bytes;
    const totalRef = phys || usable;

    const summaryEl = el("memSummary");
    const nextSummary = phys ? fmtGiB(phys) : fmtGiB(usable);
    if (animateFlash && summaryEl.textContent !== nextSummary) flashValue(summaryEl);
    summaryEl.textContent = nextSummary;

    // Show live used memory pressure if os_available_bytes is reported; else usable/phys ratio.
    let pct = 100;
    let usedBytes = null;
    if (totalRef && avail != null && totalRef >= avail) {
      usedBytes = totalRef - avail;
      pct = Math.min(100, Math.max(4, Math.round((usedBytes / totalRef) * 100)));
    } else if (phys && usable) {
      pct = Math.min(100, Math.max(8, Math.round((usable / phys) * 100)));
    }

    const circumference = 2 * Math.PI * 18;
    const arc = el("memRingArc");
    if (arc) {
      arc.style.strokeDashoffset = String(circumference * (1 - pct / 100));
      arc.style.stroke = pct > 88 ? "var(--rose)" : pct > 72 ? "var(--amber)" : "var(--accent)";
    }
    const bar = el("memBarFill");
    if (bar) {
      bar.style.width = `${pct}%`;
    }

    const subParts = [];
    if (usedBytes != null && avail != null) {
      subParts.push(`Used ${fmtShortGiB(usedBytes)} (${pct}%) · Free ${fmtShortGiB(avail)}`);
    } else if (usable) {
      subParts.push(`Usable ${fmtGiB(usable)}`);
    }
    if (mem.reserved_hardware_bytes) subParts.push(`UMA ${fmtGiB(mem.reserved_hardware_bytes)}`);
    if (mem.swap_total_bytes) subParts.push(`Swap ${fmtShortGiB(mem.swap_total_bytes)}`);
    const subEl = el("memSubtext");
    const nextSub = subParts.join(" · ") || "Memory stats unavailable";
    if (animateFlash && subEl.textContent !== nextSub) flashValue(subEl);
    subEl.textContent = nextSub;

    const vPill = el("memVerdict");
    const upg = mem.upgradability;
    if (upg === "upgradable" || upg === "hybrid_soldered_plus_slot") {
      vPill.className = "verdict-pill verdict-ok";
      vPill.textContent = mem.recommended_max_addition_bytes
        ? `+${fmtGiB(mem.recommended_max_addition_bytes)}`
        : "Upgradable";
    } else if (upg === "soldered_not_upgradable" || upg === "virtualized_guest") {
      vPill.className = "verdict-pill verdict-bad";
      vPill.textContent = upg === "soldered_not_upgradable" ? "Soldered / Unified" : "Virtualized";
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
      const detail = [
        s.manufacturer,
        s.memory_type,
        s.form_factor,
        s.configured_speed_mts ? `${s.configured_speed_mts} MT/s` : null,
      ]
        .filter(Boolean)
        .join(" · ");
      if (detail) box.appendChild(makeNode("div", "slot-sub", detail));
      slotsGrid.appendChild(box);
    }
  }

  function renderCpuSection(cpu, animateFlash) {
    el("cpuModel").textContent = cpu.model_name || "Unknown CPU";
    el("cpuCoreRatio").textContent =
      cpu.physical_cores != null ? `${cpu.physical_cores}C / ${cpu.logical_threads || "?"}T` : "--";

    const loadBadge = el("cpuLoadBadge");
    const sparkWrap = el("cpuSparkWrap");
    if (cpu.load_avg_1m != null) {
      const nextLoad = `load ${Number(cpu.load_avg_1m).toFixed(2)}`;
      if (animateFlash && loadBadge.textContent !== nextLoad) flashValue(loadBadge);
      loadBadge.textContent = nextLoad;
      loadBadge.classList.remove("hidden");

      loadHistory.push(Number(cpu.load_avg_1m));
      if (loadHistory.length > 24) loadHistory.shift();
      sparkWrap.classList.remove("hidden");
      renderSparkline(el("cpuSparkline"), loadHistory);
    } else {
      loadBadge.classList.add("hidden");
      sparkWrap.classList.add("hidden");
    }

    const cpuTags = el("cpuTags");
    clearNode(cpuTags);
    if (cpu.p_cores != null || cpu.e_cores != null) {
      cpuTags.appendChild(makeNode("span", "tag-chip", `${cpu.p_cores || 0}P / ${cpu.e_cores || 0}E`));
    }
    if (cpu.l2_bytes) {
      cpuTags.appendChild(makeNode("span", "tag-chip", `L2 ${Math.round(cpu.l2_bytes / (1024 * 1024))} MiB`));
    }
    if (cpu.l3_bytes) {
      cpuTags.appendChild(makeNode("span", "tag-chip", `L3 ${Math.round(cpu.l3_bytes / (1024 * 1024))} MiB`));
    }
    if (cpu.cgroup_cpu_quota_cores) {
      cpuTags.appendChild(makeNode("span", "tag-chip", `cgroup ${cpu.cgroup_cpu_quota_cores} cores`));
    }
  }

  function renderPowerNetSection(pwr, net) {
    const therms = pwr.thermals || [];
    const bats = pwr.batteries || [];
    if (therms.length) {
      el("thermalBadge").textContent = `${therms[0].temp_celsius}°C`;
    } else if (bats.length && bats[0].charge_pct != null) {
      el("thermalBadge").textContent = `${Math.round(bats[0].charge_pct)}% · ${pwr.ac_online ? "AC" : "Batt"}`;
    } else {
      el("thermalBadge").textContent = pwr.ac_online === true ? "AC Power" : pwr.ac_online === false ? "Battery" : "No sensors";
    }

    const pnList = el("powerNetList");
    clearNode(pnList);
    for (const b of bats) {
      const item = makeNode("div", "mini-item");
      const pctStr = b.charge_pct != null ? `${Math.round(b.charge_pct)}%` : `${b.health_pct ?? "--"}% health`;
      const top = makeNode("div", "mini-item-top");
      top.appendChild(makeNode("span", "", `${b.name}: ${pctStr}`));
      if (b.health_pct != null) {
        top.appendChild(makeNode("span", "tag-chip", `${b.health_pct}% health`));
      }
      item.appendChild(top);

      const subBits = [
        b.status || null,
        b.cycle_count != null ? `${b.cycle_count} cycles` : null,
        b.power_now_uw ? `${(b.power_now_uw / 1_000_000).toFixed(2)} W` : null,
        b.time_remaining_min ? `${Math.floor(b.time_remaining_min / 60)}h ${b.time_remaining_min % 60}m left` : null,
      ].filter(Boolean);
      item.appendChild(makeNode("div", "mini-item-sub", subBits.join(" · ") || "--"));

      if (b.charge_pct != null) {
        const track = makeNode("div", "bat-bar-track");
        const fill = makeNode("div", "bat-bar-fill");
        const pctVal = Math.max(2, Math.min(100, b.charge_pct));
        fill.style.width = `${pctVal}%`;
        if (String(b.status || "").toLowerCase().includes("charging") && !String(b.status || "").toLowerCase().includes("discharging")) {
          fill.classList.add("bat-charging");
        } else if (pctVal <= 20) {
          fill.classList.add("bat-low");
        } else if (pctVal <= 40) {
          fill.classList.add("bat-warn");
        }
        track.appendChild(fill);
        item.appendChild(track);
      }
      pnList.appendChild(item);
    }
    for (const ad of (net.adapters || []).slice(0, 6)) {
      const item = makeNode("div", "mini-item");
      const top = makeNode("div", "mini-item-top");
      top.appendChild(makeNode("span", "", `${ad.interface} (${ad.kind})`));
      top.appendChild(
        makeNode(
          "span",
          ad.operstate === "up" ? "verdict-pill verdict-ok" : "tag-chip",
          ad.operstate || "--"
        )
      );
      item.appendChild(top);
      item.appendChild(makeNode("div", "mini-item-sub", `port/drv:${ad.driver || "--"}`));
      pnList.appendChild(item);
    }
  }

  function renderStateControls(state) {
    const profileSel = el("profileSelect");
    clearNode(profileSel);
    if (state.live_profile_name) {
      profileSel.appendChild(makeNode("option", "", state.live_profile_name));
    } else if (state.is_live_linux_supported) {
      profileSel.appendChild(makeNode("option", "", "live-linux"));
    }
    for (const p of state.available_profiles || []) {
      profileSel.appendChild(makeNode("option", "", p));
    }
    profileSel.value = state.active_profile;

    isLiveHost = Boolean(state.is_live_host);
    const nextCloud = Boolean(state.is_cloud_hosted);
    if (nextCloud !== isCloudHosted) {
      isCloudHosted = nextCloud;
      livePollMs = isCloudHosted ? 15000 : 3000;
      startLivePolling();
    }
    updateLiveBadge();

    const hostModeBadge = el("hostModeBadge");
    if (hostModeBadge) {
      hostModeBadge.textContent = isLiveHost
        ? isCloudHosted
          ? `CLOUD SERVER (VERCEL) · ${String(state.active_profile || "live").toUpperCase()}`
          : `REAL HOST · ${String(state.active_profile || "live").toUpperCase()}`
        : isCloudHosted
          ? `CLOUD DEMO · ${state.active_profile}`
          : `SNAPSHOT · ${state.active_profile}`;
    }

    const heroTitle = el("heroTitle");
    if (heroTitle) {
      if (state.active_profile === "live-macos") {
        heroTitle.textContent = "Ask anything about your Mac's real hardware";
      } else if (state.active_profile === "live-linux") {
        heroTitle.textContent = "Ask anything about your Linux hardware";
      } else {
        heroTitle.textContent = `Inspecting ${state.active_profile} hardware snapshot`;
      }
    }

    const effProv = state.provider === "none" ? "local_analyzer" : state.provider;
    el("providerSelect").value = effProv;
    el("modalProvider").value = effProv;

    const pill = el("privacyBadge");
    const privText = el("privacyText");
    if (state.privacy_mode === "remote_redacted") {
      pill.className = "privacy-chip chip-remote";
      privText.textContent = `REMOTE_REDACTED · ${state.model}`;
    } else {
      pill.className = "privacy-chip chip-safe";
      privText.textContent = `LOCAL_STRICT · ${state.model}`;
    }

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
    currentSnapshot = payload;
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
    el("systemOsKernel").textContent = `${caps.os_name || "OS"} · kernel ${caps.kernel_release || "--"}`;
    const sysTags = el("systemBadges");
    clearNode(sysTags);
    if (plat.bios_version) {
      sysTags.appendChild(makeNode("span", "tag-chip", plat.bios_version));
    }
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

    renderMemorySection(mem, false);
    renderCpuSection(cpu, false);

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
      const subParts2 = [
        d.model,
        d.smart_health ? `SMART:${d.smart_health}` : null,
        d.pcie_max_link ? `${d.pcie_max_link}` : null,
      ].filter(Boolean);
      if (subParts2.length) item.appendChild(makeNode("div", "mini-item-sub", subParts2.join(" · ")));
      storList.appendChild(item);
    }
    const linBox = el("lineageBox");
    clearNode(linBox);
    const lineage = stor.root_mount_lineage || [];
    if (lineage.length) {
      const encLabel = stor.root_is_encrypted === true
        ? (lineage.some((n) => String(n).toLowerCase().includes("apfs")) ? "FileVault /:" : "LUKS /:")
        : "/:";
      linBox.appendChild(makeNode("span", "tag-chip", encLabel));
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
        g.driver ? `${g.driver}` : null,
        g.vram_total_bytes ? `VRAM ${fmtGiB(g.vram_total_bytes)}` : null,
        g.gtt_shared_bytes ? `Shared ${fmtGiB(g.gtt_shared_bytes)}` : null,
        g.runtime_pm_status ? `PM:${g.runtime_pm_status}` : null,
      ]
        .filter(Boolean)
        .join(" · ");
      if (sub) item.appendChild(makeNode("div", "mini-item-sub", sub));
      gpuList.appendChild(item);
    }

    renderPowerNetSection(pwr, net);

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

  function appendThinkingIndicator() {
    const thread = el("threadAnchor");
    const existing = el("typingIndicator");
    if (existing) existing.remove();
    const card = makeNode("div", "msg-card msg-assistant");
    card.id = "typingIndicator";
    const row = makeNode("div", "typing-row");
    const dots = makeNode("span", "typing-dots");
    dots.appendChild(makeNode("span"));
    dots.appendChild(makeNode("span"));
    dots.appendChild(makeNode("span"));
    row.appendChild(dots);
    row.appendChild(makeNode("span", "", "Probing live hardware & running symbolic verifier..."));
    card.appendChild(row);
    thread.appendChild(card);
    const scroller = el("chatMessages");
    scroller.scrollTo({ top: scroller.scrollHeight, behavior: "smooth" });
    return card;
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
    scroller.scrollTo({ top: scroller.scrollHeight, behavior: "smooth" });
  }

  async function sendQuestion(questionText) {
    const q = questionText.trim();
    if (!q) return;
    lastQuestion = q;
    appendChatMessage("user", q);
    el("chatInput").value = "";
    el("sendBtn").disabled = true;
    el("elevationBanner").classList.add("hidden");
    const thinking = appendThinkingIndicator();

    try {
      const res = await apiPost("/api/chat", { message: q });
      thinking.remove();
      appendChatMessage("assistant", res.answer, res);
      if (res.state) renderStateControls(res.state);
      if ((res.elevation_needs || []).length) {
        el("elevationReason").textContent = res.elevation_needs[0].reason;
        el("elevationBanner").classList.remove("hidden");
      }
    } catch (err) {
      thinking.remove();
      appendChatMessage("assistant", `Error: ${err.message}`, { verification_passed: false });
    } finally {
      el("sendBtn").disabled = false;
      el("chatInput").focus();
    }
  }

  async function reloadInspection() {
    const data = await apiGet("/api/inspect");
    loadHistory.length = 0;
    renderTelemetry(data);
  }

  async function pollLiveTelemetry() {
    if (!liveEnabled || !isLiveHost || document.visibilityState !== "visible") return;
    try {
      const live = await apiGet("/api/live");
      if (!live.is_live) return;
      if (live.memory) renderMemorySection(live.memory, true);
      if (live.cpu) renderCpuSection(live.cpu, true);
      const net = currentSnapshot?.snapshot?.inspect_network_hardware?.structured_data || {};
      if (live.power_thermal) renderPowerNetSection(live.power_thermal, net);
    } catch (_) {
      /* ignore transient poll error */
    }
  }

  function startLivePolling() {
    if (liveTimer) clearInterval(liveTimer);
    liveTimer = setInterval(pollLiveTelemetry, livePollMs);
  }

  let liveEvalBootstrapped = false;

  function renderEvalCards(gridEl, results, { isLive = false } = {}) {
    clearNode(gridEl);
    for (const r of results || []) {
      const card = makeNode("div", isLive ? "eval-card eval-card-live" : "eval-card");
      const top = makeNode("div", "mini-item-top");
      top.appendChild(makeNode("span", "", r.title || r.case_id));
      top.appendChild(
        makeNode("span", r.passed ? "verdict-pill verdict-ok" : "verdict-pill verdict-bad", r.passed ? "PASS" : "FAIL")
      );
      card.appendChild(top);
      card.appendChild(makeNode("div", "mini-item-sub", `${r.latency_ms} ms · ${(r.tools_called || []).join(", ")}`));
      card.appendChild(makeNode("div", "metric-caption", r.answer_preview));
      gridEl.appendChild(card);
    }
  }

  function renderLiveEvalReport(report) {
    const summary = el("liveEvalSummary");
    const grid = el("liveEvalResults");
    if (!summary || !grid) return;
    if (!report || !report.supported) {
      summary.className = "eval-banner";
      summary.classList.remove("hidden");
      summary.textContent = "Live host check unavailable on this host OS.";
      clearNode(grid);
      return;
    }
    summary.className = "eval-banner eval-banner-live";
    summary.classList.remove("hidden");
    summary.textContent = `Passed ${report.passed} / ${report.total} live checks (${Math.round(report.pass_rate * 100)}%) on ${report.host_label}`;
    renderEvalCards(grid, report.results, { isLive: true });
    liveEvalBootstrapped = true;
  }

  async function runLiveHostEval({ silent = false } = {}) {
    const btn = el("runLiveEvalBtn");
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Checking your machine...";
    }
    try {
      const report = await apiPost("/api/eval/live", {});
      renderLiveEvalReport(report);
      if (!silent) showToast(`Live check passed ${report.passed}/${report.total} on ${report.backend}`);
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = "Run Live Self-Check";
      }
    }
  }

  document.querySelectorAll(".seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".seg-btn").forEach((b) => {
        b.classList.remove("active");
        b.setAttribute("aria-selected", "false");
      });
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      el(btn.dataset.tab).classList.add("active");
      updateTabGlider();
      if (btn.dataset.tab === "evalTab" && isLiveHost && !liveEvalBootstrapped) {
        runLiveHostEval({ silent: true }).catch(() => {});
      }
    });
  });

  window.addEventListener("resize", updateTabGlider);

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

  el("liveToggleBtn").addEventListener("click", () => {
    if (!isLiveHost) {
      showToast("Live streaming applies to live host profiles");
      return;
    }
    liveEnabled = !liveEnabled;
    updateLiveBadge();
    if (liveEnabled) {
      pollLiveTelemetry();
      showToast("Live 3s telemetry stream resumed");
    } else {
      showToast("Live telemetry stream paused");
    }
  });

  el("themeToggleBtn").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme") || "light";
    const next = cur === "dark" ? "light" : "dark";
    applyTheme(next);
    showToast(`Switched to ${next} theme`);
  });

  el("profileSelect").addEventListener("change", async (e) => {
    const target = e.target.value;
    await apiPost("/api/config", { profile: target });
    await reloadInspection();
    showToast(`Switched target to ${target}`);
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
      showToast(`Engine set to ${prov}`);
    } catch (err) {
      appendChatMessage("assistant", `Config switch failed: ${err.message}`);
    }
  });

  el("refreshBtn").addEventListener("click", async () => {
    const btn = el("refreshBtn");
    btn.classList.add("is-spinning");
    try {
      const data = await apiPost("/api/refresh", {});
      await reloadInspection();
      if (data.state) renderStateControls(data.state);
      showToast("Hardware telemetry refreshed");
    } finally {
      btn.classList.remove("is-spinning");
    }
  });

  el("exportBtn").addEventListener("click", () => {
    window.open("/api/export?fmt=markdown", "_blank");
    showToast("Exported Markdown session report");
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
      showToast("Engine & privacy settings applied");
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

  el("runLiveEvalBtn").addEventListener("click", () => {
    runLiveHostEval().catch((err) => showToast(`Live check failed: ${err.message}`));
  });

  el("runEvalBtn").addEventListener("click", async () => {
    const btn = el("runEvalBtn");
    btn.disabled = true;
    btn.textContent = "Running...";
    try {
      const report = await apiPost("/api/eval", {});
      if (report.live_host) {
        renderLiveEvalReport(report.live_host);
      }
      const summary = el("evalSummary");
      summary.classList.remove("hidden");
      summary.textContent = `Passed ${report.passed} / ${report.total} cases (${Math.round(report.pass_rate * 100)}%) across 6 Virtual Laptop profiles`;
      renderEvalCards(el("evalResults"), report.results, { isLive: false });
      const liveTxt = report.live_host ? ` · Live ${report.live_host.passed}/${report.live_host.total}` : "";
      showToast(`Regression ${report.passed}/${report.total}${liveTxt}`);
    } finally {
      btn.disabled = false;
      btn.textContent = "Run All (Live + 8 Snapshots)";
    }
  });

  initTheme();
  updateTabGlider();
  startLivePolling();
  reloadInspection()
    .then(() => {
      updateTabGlider();
      if (isLiveHost) showToast("Connected to live machine telemetry");
    })
    .catch((err) => {
      el("systemModel").textContent = `Failed to load telemetry: ${err.message}`;
    });
})();
