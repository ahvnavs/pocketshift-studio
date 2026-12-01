/* PocketShift v2.0 Console Controller */
(function () {
  "use strict";

  const state = {
    perspective: "dev",
    overview: null,
    systemInfo: null,
    topology: null,
    selectedNodeId: "control-plane",
    catalog: null,
    catalogFilter: "all",
    cloud: null,
    templates: [],
    selectedTemplate: "python-fastapi",
    blueprints: null,
    activeBlueprintFile: null,
    currentAudit: null,
    severityFilter: "ALL",
    findingSearch: "",
    currentDiagnosis: null,
    eventCategoryFilter: "",
    aiStatus: null,
    sseSource: null,
    cmdFiltered: [],
    cmdActiveIdx: 0,
  };

  const RULE_CATEGORY = {
    AWS_ACCESS_KEY: "security",
    GITHUB_TOKEN: "security",
    PRIVATE_KEY: "security",
    HARDCODED_SECRET: "security",
    DOCKER_ROOT_USER: "security",
    DOCKER_MISSING_USER: "security",
    K8S_PRIVILEGED_CONTAINER: "security",
    K8S_ROOT_USER: "security",
    GHA_PERMISSIVE_PERMISSIONS: "security",
    DOCKER_LATEST_TAG: "containers",
    DOCKER_MISSING_DOCKERIGNORE: "containers",
    COMPOSE_NO_MEM_LIMIT: "containers",
    COMPOSE_NO_HEALTHCHECK: "reliability",
    K8S_NO_MEM_LIMIT: "reliability",
    K8S_NO_PROBES: "reliability",
    TF_OPEN_CIDR: "cloud_iac",
    TF_IAM_WILDCARD: "cloud_iac",
  };
  const SEV_PENALTY = { HIGH: 15, MEDIUM: 7, LOW: 2 };

  function $(id) {
    return document.getElementById(id);
  }

  function escapeHtml(val) {
    return String(val == null ? "" : val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(message, kind) {
    const stack = $("toastStack");
    if (!stack) return;
    const el = document.createElement("div");
    el.className = "toast" + (kind ? " " + kind : "");
    el.textContent = message;
    stack.appendChild(el);
    setTimeout(function () {
      if (el.parentNode) el.parentNode.removeChild(el);
    }, 3200);
  }

  async function copyText(text, label) {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      showToast((label || "Copied") + " to clipboard");
    } catch (_err) {
      showToast("Clipboard unavailable; copy manually.", "warn");
    }
  }

  async function fetchJson(url, options) {
    const resp = await fetch(url, options);
    const text = await resp.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch (_e) {
      data = {};
    }
    if (!resp.ok) {
      if (resp.status === 401 && $("authModal")) {
        $("authModal").classList.remove("hidden");
      }
      const msg = (data && data.error && data.error.message) || ("HTTP " + resp.status);
      throw new Error(msg);
    }
    return data;
  }

  function fmtTime(iso) {
    if (!iso) return "";
    return String(iso).replace("T", " ").replace("Z", " UTC").slice(0, 23);
  }

  function setRingProgress(elId, score) {
    const el = $(elId);
    if (!el) return;
    const clamped = Math.max(0, Math.min(100, Number(score) || 0));
    const circ = 314.16;
    el.style.strokeDashoffset = String(circ * (1 - clamped / 100));
    if (clamped >= 85) el.style.stroke = "var(--green)";
    else if (clamped >= 60) el.style.stroke = "var(--yellow)";
    else el.style.stroke = "var(--red)";
  }

  /* ---------- Theme & Quickstart ---------- */
  function initTheme() {
    const saved = localStorage.getItem("pocketshift-theme") || "dark";
    applyTheme(saved);
  }

  function applyTheme(theme) {
    const next = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("pocketshift-theme", next);
    const icon = $("themeIcon");
    if (icon) icon.textContent = next === "light" ? "\u2600" : "\u263E";
  }

  function initQuickstart() {
    if (localStorage.getItem("pocketshift-quickstart-dismissed") === "1") {
      const banner = $("quickstartBanner");
      if (banner) banner.classList.add("hidden");
    }
  }

  /* ---------- Navigation & Perspectives ---------- */
  function switchPerspective(persp, targetId) {
    state.perspective = persp;
    document.querySelectorAll(".perspective-view").forEach(function (v) {
      v.classList.toggle("active", v.id === "view-" + persp);
    });
    document.querySelectorAll(".persp-btn").forEach(function (b) {
      b.classList.toggle("active", b.getAttribute("data-switch-persp") === persp);
    });
    document.querySelectorAll(".nav-item").forEach(function (n) {
      const matchPersp = n.getAttribute("data-perspective") === persp;
      const matchTarget = targetId ? n.getAttribute("data-target") === targetId : false;
      n.classList.toggle("active", targetId ? matchTarget : (matchPersp && n.getAttribute("data-target") === firstTargetFor(persp)));
    });
    const sidebar = $("sidebar");
    if (sidebar) sidebar.classList.remove("open");

    if (targetId) {
      const target = $(targetId);
      if (target) {
        setTimeout(function () {
          target.scrollIntoView({ behavior: "smooth", block: "start" });
        }, 40);
      }
    }

    if (persp === "admin") {
      loadAuditHistory();
      loadDiagnosisHistory();
      loadEvents();
    } else if (persp === "ai") {
      loadAiStatus();
      loadMlopsOverview();
    }
  }

  function firstTargetFor(persp) {
    if (persp === "admin") return "sec-audit";
    if (persp === "ai") return "sec-ai-hub";
    return "sec-overview";
  }

  /* ---------- Overview & System Info ---------- */
  async function loadOverview() {
    const data = await fetchJson("/api/overview");
    state.overview = data;

    $("versionPill").textContent = "v" + data.version;
    $("stateBadge").textContent = "State: " + data.env_state;

    const ed = String(data.edition || "pro").toLowerCase();
    const edBadge = $("editionBadge");
    edBadge.textContent = ed.toUpperCase();
    edBadge.className = "pill edition-pill " + (ed === "pro" ? "pro" : "community");

    const stateHints = {
      BLANK: "Blank workspace detected. Use App Scaffolder or './pocketshift new-app' to generate a clean starter in .pocketshift/.",
      EXISTING_PROJECT: "Existing project detected (mounted read-only at /workspace:ro). All scans & scaffolds leave your source untouched.",
      ACTIVE_ENV: "Active container/cluster environment detected. Inspect live topology, DevSecOps scores, and incident runbooks.",
    };
    $("stateDetail").textContent = stateHints[data.env_state] || "Ready.";

    if (data.urls) {
      $("linkProm").href = data.urls.prometheus || "http://localhost:9090";
      $("linkGrafana").href = data.urls.grafana || "http://localhost:3000";
      $("linkDocs").href = data.urls.docs || "/docs";
      $("adminProm").href = data.urls.prometheus || "http://localhost:9090";
      $("adminGrafana").href = data.urls.grafana || "http://localhost:3000";
      $("adminDocs").href = data.urls.docs || "/docs";
    }

    updateHostDbPill();
  }

  async function loadSystemInfo() {
    const data = await fetchJson("/api/system/info");
    state.systemInfo = data;
    updateHostDbPill();
  }

  function updateHostDbPill() {
    const pill = $("hostDbBadge");
    if (!pill) return;
    const rt = (state.systemInfo && state.systemInfo.runtime) || {};
    const db = (state.systemInfo && state.systemInfo.db) || (state.overview && state.overview.db) || {};
    const hostLabel = rt.host_os || "linux";
    const dbLabel = db.healthy ? ((db.backend || "sqlite") + " v" + (db.schema_version || 2)) : "db-err";
    pill.textContent = "Host: " + hostLabel + " | DB: " + dbLabel;
  }

  /* ---------- Interactive SVG Topology ---------- */
  async function loadTopology() {
    const data = await fetchJson("/api/topology");
    const dbInfo = (state.overview && state.overview.db) || (state.systemInfo && state.systemInfo.db);
    const nodes = (data.nodes || []).slice();
    const edges = (data.edges || []).slice();

    if (dbInfo && !nodes.some(function (n) { return n.id === "sqlite-db"; })) {
      nodes.push({
        id: "sqlite-db",
        label: "SQLite v" + (dbInfo.schema_version || 2) + " Store",
        group: "core",
        status: dbInfo.healthy ? "healthy" : "degraded",
        ram_cap: "0m (embedded)",
        port: null,
        db_path: dbInfo.sqlite_path,
      });
      edges.push({ from: "control-plane", to: "sqlite-db", label: "persists state" });
    }

    state.topology = { nodes: nodes, edges: edges };
    $("topologyCountPill").textContent = nodes.length + " nodes";
    renderTopologySvg();
    inspectTopologyNode(state.selectedNodeId);
  }

  function nodeColor(node) {
    if (node.locked) return "var(--purple)";
    if (node.status === "healthy" || node.status === "running") return "var(--green)";
    if (node.group === "app") return "var(--blue)";
    return "var(--text-muted)";
  }

  function renderTopologySvg() {
    const svg = $("topologySvg");
    if (!svg || !state.topology) return;
    const nodes = state.topology.nodes;
    const edges = state.topology.edges;

    const coreNodes = nodes.filter(function (n) { return n.group === "core" || n.group === "observability"; });
    const appNodes = nodes.filter(function (n) { return n.group === "app"; });
    const catNodes = nodes.filter(function (n) { return n.group === "catalog"; });

    const pos = {};
    // Top row: observability + core + sqlite
    const topPositions = {
      "prometheus": { x: 145, y: 65 },
      "grafana": { x: 145, y: 175 },
      "control-plane": { x: 430, y: 120 },
      "sqlite-db": { x: 715, y: 65 },
    };
    coreNodes.forEach(function (n, idx) {
      if (topPositions[n.id]) {
        pos[n.id] = topPositions[n.id];
      } else {
        pos[n.id] = { x: 430 + (idx % 2 === 0 ? -160 : 160), y: 60 + idx * 55 };
      }
    });

    // Apps on upper-right
    appNodes.forEach(function (n, idx) {
      pos[n.id] = { x: 715, y: 145 + idx * 58 };
    });

    // Catalog row across bottom
    const catCount = Math.max(1, catNodes.length);
    const marginX = 76;
    const spanX = 860 - marginX * 2;
    catNodes.forEach(function (n, idx) {
      const x = catCount === 1 ? 430 : marginX + (spanX * idx) / (catCount - 1);
      const y = idx % 2 === 0 ? 305 : 345;
      pos[n.id] = { x: x, y: y };
    });

    const nodeW = 148;
    const nodeH = 44;
    let out = "";

    // Edges
    edges.forEach(function (e) {
      const a = pos[e.from];
      const b = pos[e.to];
      if (!a || !b) return;
      const mx = (a.x + b.x) / 2;
      const my = (a.y + b.y) / 2 - 14;
      out += '<path d="M ' + a.x + " " + a.y + " Q " + mx + " " + my + " " + b.x + " " + b.y +
        '" fill="none" stroke="var(--border-strong)" stroke-width="1.6" stroke-dasharray="4 3" />';
      out += '<text x="' + mx + '" y="' + (my + 2) + '" text-anchor="middle" fill="var(--text-muted)" font-size="9.5" font-family="var(--mono)">' +
        escapeHtml(e.label || "") + "</text>";
    });

    // Nodes
    nodes.forEach(function (n) {
      const p = pos[n.id];
      if (!p) return;
      const x = p.x - nodeW / 2;
      const y = p.y - nodeH / 2;
      const color = nodeColor(n);
      const selCls = state.selectedNodeId === n.id ? " selected" : "";
      const portText = n.port ? ":" + n.port : (n.ram_cap || "");
      out += '<g class="topo-node' + selCls + '" data-node-id="' + escapeHtml(n.id) + '">';
      out += '<rect x="' + x + '" y="' + y + '" width="' + nodeW + '" height="' + nodeH +
        '" rx="8" fill="var(--surface)" stroke="var(--border-strong)" stroke-width="1.4" />';
      out += '<circle cx="' + (x + 13) + '" cy="' + (y + 15) + '" r="4.5" fill="' + color + '" />';
      out += '<text x="' + (x + 23) + '" y="' + (y + 18) + '" fill="var(--text)" font-size="11" font-weight="700">' +
        escapeHtml(String(n.label).slice(0, 18)) + "</text>";
      out += '<text x="' + (x + 12) + '" y="' + (y + 34) + '" fill="var(--text-muted)" font-size="9.5" font-family="var(--mono)">' +
        escapeHtml(n.status + " \u2022 " + portText) + "</text>";
      out += "</g>";
    });

    svg.innerHTML = out;
    svg.querySelectorAll(".topo-node").forEach(function (el) {
      el.addEventListener("click", function () {
        inspectTopologyNode(el.getAttribute("data-node-id"));
      });
    });
  }

  function inspectTopologyNode(nodeId) {
    if (!state.topology) return;
    const node = state.topology.nodes.find(function (n) { return n.id === nodeId; }) || state.topology.nodes[0];
    if (!node) return;
    state.selectedNodeId = node.id;
    renderTopologySvg();

    const conns = state.topology.edges.filter(function (e) {
      return e.from === node.id || e.to === node.id;
    });
    const drawer = $("drawerContent");
    if (!drawer) return;
    const svc = state.catalog && state.catalog.services
      ? state.catalog.services.find(function (s) { return s.id === node.id; })
      : null;

    let cmdBlock = "";
    if (svc && !svc.locked) {
      const cmd = svc.running ? svc.remove_cmd : svc.install_cmd;
      cmdBlock = '<div style="margin-top:8px;"><div class="meta-label">CLI Command</div>' +
        '<div class="copy-cmd-row"><code>' + escapeHtml(cmd) + '</code>' +
        '<button class="btn btn-sm" data-copy-val="' + escapeHtml(cmd) + '" type="button">Copy</button></div></div>';
    } else if (svc && svc.locked) {
      cmdBlock = '<div style="margin-top:8px;"><span class="btn pro-btn btn-sm">Unlock Pro ($24)</span></div>';
    }

    drawer.innerHTML =
      '<div class="drawer-title">' + escapeHtml(node.label) + "</div>" +
      '<div class="drawer-kv"><span>ID</span><code>' + escapeHtml(node.id) + "</code></div>" +
      '<div class="drawer-kv"><span>Group</span><strong>' + escapeHtml(node.group) + "</strong></div>" +
      '<div class="drawer-kv"><span>Status</span><strong>' + escapeHtml(node.status) + "</strong></div>" +
      '<div class="drawer-kv"><span>RAM Cap</span><strong>' + escapeHtml(node.ram_cap || "n/a") + "</strong></div>" +
      (node.port ? '<div class="drawer-kv"><span>Port</span><code>' + escapeHtml(node.port) + "</code></div>" : "") +
      (node.stack ? '<div class="drawer-kv"><span>Stack</span><code>' + escapeHtml(node.stack) + "</code></div>" : "") +
      (node.db_path ? '<div class="drawer-kv"><span>Path</span><code>' + escapeHtml(node.db_path) + "</code></div>" : "") +
      '<div style="margin-top:6px;"><div class="meta-label">Connections (' + conns.length + ")</div>" +
      (conns.length
        ? conns.map(function (c) {
            return '<div class="muted" style="font-size:0.76rem;">' + escapeHtml(c.from + " \u2192 " + c.to + " (" + c.label + ")") + "</div>";
          }).join("")
        : '<div class="muted" style="font-size:0.76rem;">Idle (start via Catalog to bridge)</div>') +
      "</div>" +
      cmdBlock;
  }

  /* ---------- Workspace Intelligence ---------- */
  async function loadWorkspaceSummary() {
    const data = await fetchJson("/api/workspace/summary");
    $("wsPathLabel").textContent = data.workspace || "/workspace";
    $("wsReadOnlyBadge").textContent = data.read_only ? "Read-Only (:ro)" : "Workspace";
    $("wsScoreVal").textContent = data.readiness_score + "%";
    setRingProgress("wsRingFg", data.readiness_score);
    $("wsTotalFiles").textContent = data.total_files;
    $("wsTotalDirs").textContent = data.total_dirs;

    const langs = data.languages || [];
    $("wsLangsChips").innerHTML = langs.length
      ? langs.map(function (l) { return '<span class="chip ok">' + escapeHtml(l) + "</span>"; }).join("")
      : '<span class="muted">No language files detected</span>';

    const fws = data.frameworks || [];
    $("wsFrameworksChips").innerHTML = fws.map(function (f) {
      return '<span class="chip">' + escapeHtml(f) + "</span>";
    }).join("");

    const infra = data.infrastructure || {};
    const infraLabels = [
      ["Dockerfile", infra.has_dockerfile],
      ["Compose", infra.has_compose],
      ["Kubernetes/Helm", infra.has_kubernetes],
      ["Terraform", infra.has_terraform],
      ["GitHub Actions", infra.has_github_actions],
    ];
    $("wsInfraFlags").innerHTML = infraLabels.map(function (pair) {
      return '<span class="chip ' + (pair[1] ? "ok" : "off") + '">' +
        (pair[1] ? "\u2713 " : "\u2022 ") + escapeHtml(pair[0]) + "</span>";
    }).join("");

    const entries = Object.entries(data.file_counts_by_type || {}).slice(0, 6);
    const maxCount = Math.max(1, entries.reduce(function (m, e) { return Math.max(m, e[1]); }, 1));
    $("wsFileTypes").innerHTML = entries.length
      ? entries.map(function (e) {
          const pct = Math.round((e[1] / maxCount) * 100);
          return '<div class="bar-row"><code>' + escapeHtml(e[0]) + '</code>' +
            '<div class="bar-track"><div class="bar-fill" style="width:' + pct + '%"></div></div>' +
            "<span>" + e[1] + "</span></div>";
        }).join("")
      : '<span class="muted">No files</span>';

    $("wsChecklist").innerHTML = (data.readiness_checks || []).map(function (c) {
      return '<div class="check-row">' +
        '<span class="check-icon ' + (c.passed ? "pass" : "fail") + '">' + (c.passed ? "\u2713" : "!") + "</span>" +
        "<div><strong>" + escapeHtml(c.name) + "</strong> <span class=\"muted\">(" + c.weight + " pts)</span>" +
        '<div class="muted" style="font-size:0.75rem;">' + escapeHtml(c.detail) + "</div></div></div>";
    }).join("");
  }

  /* ---------- Scaffolder & Blueprints ---------- */
  async function loadTemplates() {
    const data = await fetchJson("/api/devops/templates");
    state.templates = data.templates || [];
    renderTemplates();
  }

  function renderTemplates() {
    const wrap = $("templateCards");
    if (!wrap) return;
    wrap.innerHTML = state.templates.map(function (t) {
      const sel = t.id === state.selectedTemplate ? " selected" : "";
      return '<button class="tpl-card' + sel + '" data-tpl-id="' + escapeHtml(t.id) + '" type="button">' +
        '<div class="tpl-card-head"><span>' + escapeHtml(t.name) + '</span><span class="pill">' + escapeHtml(t.language) + "</span></div>" +
        "<p>" + escapeHtml(t.description) + "</p></button>";
    }).join("");

    wrap.querySelectorAll(".tpl-card").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.selectedTemplate = btn.getAttribute("data-tpl-id");
        $("blueprintStack").value = state.selectedTemplate;
        renderTemplates();
      });
    });
  }

  async function runScaffold() {
    const appName = ($("scaffoldAppName").value || "").trim() || state.selectedTemplate;
    const btn = $("scaffoldRunBtn");
    btn.disabled = true;
    try {
      const data = await fetchJson("/api/devops/scaffold", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ template: state.selectedTemplate, app_name: appName }),
      });
      const box = $("scaffoldResult");
      box.classList.remove("hidden");
      box.innerHTML =
        "<div><strong>Scaffolded:</strong> <code>" + escapeHtml(data.display_path) + "</code> " +
        '<span class="pill ok-pill">Workspace Untouched</span></div>' +
        '<div class="muted" style="margin:6px 0;">Files (' + data.files.length + "): " +
        data.files.map(function (f) { return "<code>" + escapeHtml(f) + "</code>"; }).join(" ") + "</div>" +
        '<div class="meta-label" style="margin-top:8px;">Next Commands</div>' +
        data.next_steps.map(function (step) {
          return '<div class="copy-cmd-row" style="margin-top:4px;"><code>' + escapeHtml(step) + '</code>' +
            '<button class="btn btn-sm" data-copy-val="' + escapeHtml(step) + '" type="button">Copy</button></div>';
        }).join("");
      showToast("Scaffolded " + data.app_name + " into " + data.display_path);
      loadOverview();
      loadTopology();
    } catch (err) {
      showToast("Scaffold error: " + err.message, "error");
    } finally {
      btn.disabled = false;
    }
  }

  async function runBlueprints() {
    const stack = $("blueprintStack").value;
    const appName = ($("blueprintAppName").value || "").trim() || "pocketshift-app";
    const btn = $("blueprintRunBtn");
    btn.disabled = true;
    try {
      const data = await fetchJson("/api/devops/blueprints", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ stack: stack, app_name: appName }),
      });
      state.blueprints = data;
      state.activeBlueprintFile = (data.file_list && data.file_list[0]) || null;
      renderBlueprintPreview();
      showToast("Generated production blueprints in " + data.display_path);
    } catch (err) {
      showToast("Blueprint error: " + err.message, "error");
    } finally {
      btn.disabled = false;
    }
  }

  function renderBlueprintPreview() {
    const bp = state.blueprints;
    const wrap = $("blueprintPreview");
    if (!bp || !wrap) return;
    wrap.classList.remove("hidden");
    $("bpPathMeta").textContent = "Saved to " + bp.display_path + " (" + bp.stack + ")";
    const tabs = $("bpFileTabs");
    tabs.innerHTML = (bp.file_list || []).map(function (fname) {
      const active = fname === state.activeBlueprintFile ? " active" : "";
      return '<button class="file-tab' + active + '" data-bp-file="' + escapeHtml(fname) + '" type="button">' + escapeHtml(fname) + "</button>";
    }).join("");
    tabs.querySelectorAll(".file-tab").forEach(function (b) {
      b.addEventListener("click", function () {
        state.activeBlueprintFile = b.getAttribute("data-bp-file");
        renderBlueprintPreview();
      });
    });
    const content = (bp.files && state.activeBlueprintFile && bp.files[state.activeBlueprintFile]) || "";
    $("bpCodeViewer").textContent = content;
  }

  /* ---------- OperatorHub Catalog & Cloud Lab ---------- */
  async function loadCatalog() {
    const data = await fetchJson("/api/catalog");
    state.catalog = data;
    renderCatalog();
  }

  function renderCatalog() {
    const grid = $("catalogGrid");
    if (!grid || !state.catalog) return;
    const filter = state.catalogFilter;
    const services = (state.catalog.services || []).filter(function (svc) {
      if (filter === "running") return Boolean(svc.running);
      if (filter === "community") return svc.tier === "community";
      if (filter === "pro") return svc.tier === "pro";
      return true;
    });

    if (!services.length) {
      grid.innerHTML = '<p class="muted">No catalog services match this filter.</p>';
      return;
    }

    grid.innerHTML = services.map(function (svc) {
      const cmd = svc.running ? svc.remove_cmd : svc.install_cmd;
      const statusBadge = svc.locked
        ? '<span class="pill" style="border-color:var(--purple);color:var(--purple);">PRO LOCKED</span>'
        : (svc.running
            ? '<span class="pill ok-pill">Running</span>'
            : '<span class="pill">Idle (0 MB)</span>');
      const actionHtml = svc.locked
        ? '<button class="btn pro-btn btn-sm" data-copy-val="' + escapeHtml(svc.install_cmd) + '" type="button">' +
          escapeHtml(svc.upgrade_cta || "Unlock Pro ($24)") + "</button>"
        : '<div class="copy-cmd-row"><code>' + escapeHtml(cmd) + '</code>' +
          '<button class="btn btn-sm" data-copy-val="' + escapeHtml(cmd) + '" type="button">Copy</button></div>';

      return '<div class="svc-card">' +
        '<div><div class="svc-top"><div><div class="svc-title">' + escapeHtml(svc.name) + "</div>" +
        '<div class="svc-meta">' + escapeHtml(svc.category) + " \u2022 RAM Cap " + escapeHtml(svc.ram_limit) + "</div></div>" +
        statusBadge + "</div>" +
        '<p class="muted" style="margin-top:8px;font-size:0.8rem;">' + escapeHtml(svc.description) + "</p></div>" +
        "<div>" + actionHtml + "</div></div>";
    }).join("");
  }

  async function loadCloudStatus() {
    const data = await fetchJson("/api/cloud/status");
    state.cloud = data;
    $("cloudZeroCostBadge").textContent = data.zero_cloud_cost ? "$0 Cloud Spend" : "Cloud Lab";

    const aws = data.aws_mock || {};
    const az = data.azure_mock || {};
    const dataSvcs = data.data_services || [];

    const awsCli = ((aws.recipes && aws.recipes.cli) || []).join("\n");
    const awsTf = (aws.recipes && aws.recipes.terraform_provider) || "";
    const azCli = ((az.recipes && az.recipes.cli) || []).join("\n");
    const azPy = (az.recipes && az.recipes.python_sdk) || "";

    $("cloudLabBody").innerHTML =
      '<div class="subpanel">' +
        '<div class="svc-top"><strong>' + escapeHtml(aws.name || "AWS LocalStack") + "</strong>" +
        '<span class="pill ' + (aws.running ? "ok-pill" : "") + '">' + (aws.running ? "Running (" + escapeHtml(aws.reachable_via) + ")" : "Idle") + "</span></div>" +
        '<div class="muted" style="margin:4px 0 8px;">Endpoint: <code>' + escapeHtml(aws.host_endpoint) + "</code></div>" +
        '<div class="row-actions" style="margin-bottom:6px;">' +
        '<button class="btn btn-sm" data-copy-val="' + escapeHtml(awsCli) + '" type="button">Copy AWS CLI</button>' +
        '<button class="btn btn-sm" data-copy-val="' + escapeHtml(awsTf) + '" type="button">Copy Terraform Block</button></div>' +
        "<pre>" + escapeHtml(awsCli) + "\n\n" + escapeHtml(awsTf) + "</pre>" +
      "</div>" +
      '<div class="subpanel">' +
        '<div class="svc-top"><strong>' + escapeHtml(az.name || "Azure Azurite") + "</strong>" +
        '<span class="pill ' + (az.running ? "ok-pill" : "") + '">' + (az.running ? "Running (" + escapeHtml(az.reachable_via) + ")" : "Idle") + "</span></div>" +
        '<div class="muted" style="margin:4px 0 8px;">Ports: Blob ' + escapeHtml(az.ports && az.ports.blob && az.ports.blob.host_port) + "</div>" +
        '<div class="row-actions" style="margin-bottom:6px;">' +
        '<button class="btn btn-sm" data-copy-val="' + escapeHtml(azCli) + '" type="button">Copy Azure CLI</button>' +
        '<button class="btn btn-sm" data-copy-val="' + escapeHtml(azPy) + '" type="button">Copy Python SDK</button></div>' +
        "<pre>" + escapeHtml(azPy) + "</pre>" +
      "</div>" +
      '<div class="subpanel">' +
        '<div class="svc-top"><strong>Postgres &amp; Redis Data Services</strong><span class="pill ok-pill">Community</span></div>' +
        dataSvcs.map(function (ds) {
          return '<div style="margin-top:10px;border-top:1px solid var(--border);padding-top:8px;">' +
            '<div class="svc-top"><strong>' + escapeHtml(ds.name) + "</strong>" +
            '<span class="pill ' + (ds.running ? "ok-pill" : "") + '">' + (ds.running ? "Running" : "Idle") + "</span></div>" +
            '<div class="copy-cmd-row" style="margin-top:6px;"><code>' + escapeHtml(ds.host_connection_string) + "</code>" +
            '<button class="btn btn-sm" data-copy-val="' + escapeHtml(ds.host_connection_string) + '" type="button">Copy URI</button></div>' +
            '<div class="muted" style="margin-top:4px;font-size:0.75rem;">CLI: <code>' + escapeHtml(ds.cli_example) + "</code></div></div>";
        }).join("") +
      "</div>";
  }

  /* ---------- DevSecOps Auditor & History ---------- */
  function computeCategoryScoresFromFindings(findings) {
    const penalties = { security: 0, containers: 0, reliability: 0, cloud_iac: 0 };
    (findings || []).forEach(function (f) {
      const cat = f.category || RULE_CATEGORY[f.rule] || "security";
      const key = Object.prototype.hasOwnProperty.call(penalties, cat) ? cat : "security";
      penalties[key] += SEV_PENALTY[f.severity] || 0;
    });
    return {
      security: Math.max(0, 100 - penalties.security),
      containers: Math.max(0, 100 - penalties.containers),
      reliability: Math.max(0, 100 - penalties.reliability),
      cloud_iac: Math.max(0, 100 - penalties.cloud_iac),
    };
  }

  async function runAudit() {
    const btn = $("runAuditBtn");
    btn.disabled = true;
    $("auditSummary").textContent = "Scanning /workspace (read-only)...";
    try {
      const data = await fetchJson("/api/audit", { method: "POST" });
      renderAuditResult(data);
      showToast("Audit #" + data.audit_id + " scored " + data.score + "/100");
      loadAuditHistory();
      loadEvents();
    } catch (err) {
      showToast("Audit failed: " + err.message, "error");
    } finally {
      btn.disabled = false;
    }
  }

  function renderAuditResult(data) {
    state.currentAudit = data;
    const aid = data.audit_id || data.id;
    const score = Number(data.score != null ? data.score : 100);
    const summary = data.summary || { HIGH: 0, MEDIUM: 0, LOW: 0 };

    $("auditScoreVal").textContent = String(score);
    setRingProgress("auditRingFg", score);
    $("auditCountsRow").innerHTML =
      '<span class="sev-badge sev-HIGH">HIGH: ' + (summary.HIGH || 0) + "</span>" +
      '<span class="sev-badge sev-MEDIUM">MED: ' + (summary.MEDIUM || 0) + "</span>" +
      '<span class="sev-badge sev-LOW">LOW: ' + (summary.LOW || 0) + "</span>";
    $("auditMetaText").textContent =
      "Run #" + (aid || "-") + " \u2022 " + (data.scanned_files || 0) + " files scanned";
    $("auditSummary").textContent =
      "Audit #" + (aid || "-") + " Score: " + score + "/100 (" + (data.scanned_files || 0) + " files scanned read-only).";
    $("downloadAuditMdBtn").disabled = !aid;

    const catScores = (data.category_scores && Object.keys(data.category_scores).length)
      ? data.category_scores
      : computeCategoryScoresFromFindings(data.findings);
    const catOrder = [
      ["security", "Security"],
      ["containers", "Containers"],
      ["reliability", "Reliability"],
      ["cloud_iac", "Cloud IaC"],
    ];
    $("auditCategoryBars").innerHTML = catOrder.map(function (pair) {
      const val = Number(catScores[pair[0]] != null ? catScores[pair[0]] : 100);
      const cls = val >= 85 ? "ok" : (val >= 60 ? "warn" : "bad");
      return '<div class="bar-row"><span>' + pair[1] + "</span>" +
        '<div class="bar-track"><div class="bar-fill ' + cls + '" style="width:' + val + '%"></div></div>' +
        "<strong>" + val + "%</strong></div>";
    }).join("");

    renderFindingsTable();
  }

  function renderFindingsTable() {
    const wrap = $("auditTableWrap");
    if (!wrap || !state.currentAudit) return;
    const all = state.currentAudit.findings || [];
    const q = state.findingSearch.toLowerCase();
    const filtered = all.filter(function (f) {
      if (state.severityFilter !== "ALL" && f.severity !== state.severityFilter) return false;
      if (q) {
        const hay = (f.rule + " " + f.file + " " + f.message).toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });

    if (!all.length) {
      wrap.innerHTML = '<p class="muted" style="color:var(--green);">Zero findings detected! Workspace passed all DevSecOps checks.</p>';
      return;
    }
    if (!filtered.length) {
      wrap.innerHTML = '<p class="muted">No findings match the current severity/search filter.</p>';
      return;
    }

    wrap.innerHTML =
      "<table><thead><tr><th>Severity</th><th>Category</th><th>Rule</th><th>File</th><th>Issue &amp; Remediation</th></tr></thead><tbody>" +
      filtered.map(function (f) {
        return "<tr>" +
          '<td><span class="sev-badge sev-' + escapeHtml(f.severity) + '">' + escapeHtml(f.severity) + "</span></td>" +
          "<td><code>" + escapeHtml(f.category || "security") + "</code></td>" +
          "<td><code>" + escapeHtml(f.rule) + "</code></td>" +
          "<td><code>" + escapeHtml(f.file) + ":" + escapeHtml(f.line) + "</code></td>" +
          "<td><div>" + escapeHtml(f.message) + '</div><div class="muted" style="font-size:0.78rem;">' + escapeHtml(f.remediation) + "</div></td>" +
          "</tr>";
      }).join("") +
      "</tbody></table>";
  }

  async function loadAuditHistory() {
    const data = await fetchJson("/api/history/audits?limit=20");
    const wrap = $("auditHistoryWrap");
    const items = data.items || [];
    if (!items.length) {
      wrap.innerHTML = '<p class="muted">No persisted audit runs yet. Click "Run Security Audit" above.</p>';
      return;
    }
    wrap.innerHTML =
      "<table><thead><tr><th>ID</th><th>Timestamp</th><th>State</th><th>Score</th><th>Findings (H/M/L)</th><th>Files</th><th>Actions</th></tr></thead><tbody>" +
      items.map(function (it) {
        return '<tr class="clickable" data-load-audit="' + it.id + '">' +
          "<td><strong>#" + it.id + "</strong></td>" +
          "<td>" + escapeHtml(fmtTime(it.created_at)) + "</td>" +
          "<td><code>" + escapeHtml(it.env_state) + "</code></td>" +
          "<td><strong>" + it.score + "/100</strong></td>" +
          "<td>" + it.high_count + " / " + it.medium_count + " / " + it.low_count + "</td>" +
          "<td>" + it.scanned_files + "</td>" +
          '<td><a class="btn btn-sm" href="/api/exports/audit/' + it.id + '?format=markdown" download>Markdown</a></td>' +
          "</tr>";
      }).join("") +
      "</tbody></table>";

    wrap.querySelectorAll("tr[data-load-audit]").forEach(function (row) {
      row.addEventListener("click", function (ev) {
        if (ev.target && ev.target.tagName === "A") return;
        loadAuditDetail(row.getAttribute("data-load-audit"));
      });
    });

    if (!state.currentAudit && items.length) {
      loadAuditDetail(items[0].id);
    }
  }

  async function loadAuditDetail(auditId) {
    const row = await fetchJson("/api/history/audits/" + auditId);
    renderAuditResult(row);
  }

  /* ---------- Incident RCA & History ---------- */
  async function runDiagnose(scenario, logs) {
    $("diagStatusHint").textContent = "Analyzing incident...";
    try {
      const data = await fetchJson("/api/diagnose", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scenario: scenario || null, logs: logs || null }),
      });
      renderDiagnosis(data);
      $("diagStatusHint").textContent = "Diagnosis #" + data.diagnosis_id + " saved.";
      showToast("RCA completed: " + data.scenario);
      loadDiagnosisHistory();
      loadEvents();
    } catch (err) {
      $("diagStatusHint").textContent = "";
      showToast("Diagnosis failed: " + err.message, "error");
    }
  }

  function renderDiagnosis(data) {
    state.currentDiagnosis = data;
    const did = data.diagnosis_id || data.id;
    $("rcaResult").classList.remove("hidden");
    $("rcaTitle").textContent = data.scenario;
    $("rcaRoot").textContent = data.root_cause;
    const sev = $("rcaSeverity");
    sev.textContent = data.severity;
    sev.className = "sev-badge sev-" + data.severity;

    $("copyRunbookBtn").disabled = !data.markdown_runbook;
    $("exportDiagMdBtn").disabled = !did;

    const llmNote = data.ollama_summary || (data.llm_enriched ? "Enriched via local LLM." : "Deterministic offline RCA.");
    $("panelBeginner").innerHTML =
      "<p style=\"margin-top:0;\">" + escapeHtml(data.beginner_guide) + "</p>" +
      '<div class="muted" style="font-size:0.78rem;">' + escapeHtml(llmNote) + "</div>";

    const cmds = (data.engineer_commands || []).join("\n");
    $("panelEngineer").innerHTML =
      '<div class="row-actions" style="justify-content:flex-end;">' +
      '<button class="btn btn-sm" data-copy-val="' + escapeHtml(cmds) + '" type="button">Copy Commands</button></div>' +
      "<pre>" + escapeHtml(cmds) + "</pre>" +
      '<ul style="margin:10px 0 0;padding-left:18px;font-size:0.8rem;">' +
      (data.checklist || []).map(function (c) { return "<li>" + escapeHtml(c) + "</li>"; }).join("") +
      "</ul>";
  }

  async function loadDiagnosisHistory() {
    const data = await fetchJson("/api/history/diagnoses?limit=20");
    const wrap = $("diagHistoryWrap");
    const items = data.items || [];
    if (!items.length) {
      wrap.innerHTML = '<p class="muted">No diagnoses recorded yet. Click a scenario button above.</p>';
      return;
    }
    wrap.innerHTML =
      "<table><thead><tr><th>ID</th><th>Timestamp</th><th>Scenario</th><th>Severity</th><th>Source</th><th>Export</th></tr></thead><tbody>" +
      items.map(function (it) {
        return '<tr class="clickable" data-diag-idx="' + it.id + '">' +
          "<td><strong>#" + it.id + "</strong></td>" +
          "<td>" + escapeHtml(fmtTime(it.created_at)) + "</td>" +
          "<td><strong>" + escapeHtml(it.scenario) + "</strong></td>" +
          '<td><span class="sev-badge sev-' + escapeHtml(it.severity) + '">' + escapeHtml(it.severity) + "</span></td>" +
          "<td><code>" + escapeHtml(it.source) + "</code></td>" +
          '<td><a class="btn btn-sm" href="/api/exports/diagnosis/' + it.id + '?format=markdown" download>Markdown</a></td>' +
          "</tr>";
      }).join("") +
      "</tbody></table>";

    wrap.querySelectorAll("tr[data-diag-idx]").forEach(function (row) {
      row.addEventListener("click", function (ev) {
        if (ev.target && ev.target.tagName === "A") return;
        const idNum = Number(row.getAttribute("data-diag-idx"));
        const found = items.find(function (x) { return x.id === idNum; });
        if (found) renderDiagnosis(found);
      });
    });
  }

  /* ---------- Activity Timeline & SSE ---------- */
  async function loadEvents() {
    const cat = state.eventCategoryFilter;
    const url = "/api/history/events?limit=50" + (cat ? "&category=" + encodeURIComponent(cat) : "");
    const data = await fetchJson(url);
    const list = $("timelineList");
    const items = data.items || [];
    if (!items.length) {
      list.innerHTML = '<p class="muted">No activity events for this filter yet.</p>';
      return;
    }
    list.innerHTML = items.map(function (ev) {
      const lvlCls = ev.level === "error" ? "sev-HIGH" : (ev.level === "warn" ? "sev-MEDIUM" : "sev-LOW");
      return '<div class="timeline-item">' +
        '<div><span class="sev-badge ' + lvlCls + '">' + escapeHtml(ev.category) + "</span></div>" +
        "<div><strong>" + escapeHtml(ev.title) + "</strong>" +
        (ev.details ? '<div class="muted" style="font-size:0.76rem;">' + escapeHtml(ev.details) + "</div>" : "") +
        "</div>" +
        '<div class="muted" style="font-size:0.74rem;font-family:var(--mono);">' + escapeHtml(fmtTime(ev.created_at)) + "</div>" +
        "</div>";
    }).join("");
  }

  function connectSse() {
    if (state.sseSource) {
      state.sseSource.close();
    }
    const dot = $("sseDot");
    const label = $("sseLabel");
    try {
      const src = new EventSource("/api/events/stream");
      state.sseSource = src;
      src.addEventListener("heartbeat", function () {
        if (dot) dot.className = "pulse-dot connected";
        if (label) label.textContent = "Live";
      });
      src.addEventListener("activity", function () {
        if (dot) dot.className = "pulse-dot connected";
        if (label) label.textContent = "Live";
        if (state.perspective === "admin") loadEvents();
      });
      src.onerror = function () {
        if (dot) dot.className = "pulse-dot error";
        if (label) label.textContent = "Reconnecting";
      };
    } catch (_err) {
      if (dot) dot.className = "pulse-dot error";
      if (label) label.textContent = "Polling";
    }
  }

  /* ---------- AI Hub & MLOps ---------- */
  async function loadAiStatus() {
    const data = await fetchJson("/api/ai/status");
    state.aiStatus = data;

    const ol = data.ollama || {};
    const ml = data.mlflow || {};
    const byok = data.byok || {};
    const gemOk = Boolean(byok.gemini && byok.gemini.configured);
    const oaiOk = Boolean(byok.openai && byok.openai.configured);

    $("aiStatusGrid").innerHTML =
      '<div class="kpi-card"><div class="kpi-label">Active Provider</div>' +
      '<div class="kpi-val">' + escapeHtml(String(data.active_provider || "offline").toUpperCase()) + "</div>" +
      '<div class="muted">Offline-first deterministic engine enabled</div></div>' +

      '<div class="kpi-card"><div class="kpi-label">Ollama Local LLM</div>' +
      '<div class="kpi-val">' + (ol.running ? "Running" : "Idle") + "</div>" +
      '<div class="muted">' + (ol.running && ol.installed_models.length
        ? "Models: " + escapeHtml(ol.installed_models.join(", "))
        : "Install: <code>" + escapeHtml(ol.install_cmd) + "</code>") + "</div></div>" +

      '<div class="kpi-card"><div class="kpi-label">MLflow Tracking</div>' +
      '<div class="kpi-val">' + (ml.running ? "Ready" : "Idle") + "</div>" +
      '<div class="muted">' + (ml.running
        ? '<a href="' + escapeHtml(ml.host_url) + '" target="_blank" rel="noopener">' + escapeHtml(ml.host_url) + "</a>"
        : "Install: <code>" + escapeHtml(ml.install_cmd) + "</code>") + "</div></div>" +

      '<div class="kpi-card"><div class="kpi-label">Optional BYOK Status</div>' +
      '<div style="display:flex;flex-direction:column;gap:6px;margin-top:6px;">' +
      '<span class="pill ' + (gemOk ? "ok-pill" : "") + '">GEMINI_API_KEY: ' + (gemOk ? "Configured" : "Not Set") + "</span>" +
      '<span class="pill ' + (oaiOk ? "ok-pill" : "") + '">OPENAI_API_KEY: ' + (oaiOk ? "Configured" : "Not Set") + "</span>" +
      "</div></div>";

    const recs = ol.recommended_models || [];
    $("ollamaModelsGrid").innerHTML = recs.map(function (m) {
      return '<div class="svc-card">' +
        '<div><div class="svc-top"><strong>' + escapeHtml(m.model) + '</strong><span class="pill">' + escapeHtml(m.size_hint) + "</span></div>" +
        '<p class="muted" style="margin-top:6px;font-size:0.78rem;">' + escapeHtml(m.best_for) + "</p></div>" +
        '<div class="copy-cmd-row"><code>' + escapeHtml(m.pull_cmd) + '</code>' +
        '<button class="btn btn-sm" data-copy-val="' + escapeHtml(m.pull_cmd) + '" type="button">Copy</button></div></div>';
    }).join("");
  }

  async function askAiAssistant() {
    const q = ($("aiQuestionInput").value || "").trim();
    if (!q) {
      showToast("Enter a question or pick a quick prompt chip.", "warn");
      return;
    }
    const btn = $("aiAskBtn");
    btn.disabled = true;
    try {
      const data = await fetchJson("/api/ai/assist", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          question: q,
          provider: $("aiProviderSelect").value,
          context: ($("aiContextInput").value || "").trim(),
        }),
      });
      const box = $("aiAnswerBox");
      box.classList.remove("hidden");
      box.innerHTML =
        '<div class="panel-head" style="margin-bottom:8px;">' +
        '<div class="row-actions"><span class="pill ok-pill">' + escapeHtml(data.provider_used) + "</span>" +
        "<code>" + escapeHtml(data.model) + "</code>" +
        '<span class="pill">' + escapeHtml(data.latency_ms) + " ms</span></div>" +
        (data.offline_fallback ? '<span class="pill">Offline KB</span>' : '<span class="pill ok-pill">Live LLM</span>') +
        "</div>" +
        '<div style="white-space:pre-wrap;font-size:0.88rem;margin-bottom:10px;">' + escapeHtml(data.answer) + "</div>" +
        (data.recommendations && data.recommendations.length
          ? '<div class="meta-label">Recommendations</div><ul style="margin:0 0 10px;padding-left:18px;font-size:0.82rem;">' +
            data.recommendations.map(function (r) { return "<li>" + escapeHtml(r) + "</li>"; }).join("") + "</ul>"
          : "") +
        (data.commands && data.commands.length
          ? '<div class="meta-label">Commands</div>' + data.commands.map(function (c) {
              return '<div class="copy-cmd-row" style="margin-top:4px;"><code>' + escapeHtml(c) + '</code>' +
                '<button class="btn btn-sm" data-copy-val="' + escapeHtml(c) + '" type="button">Copy</button></div>';
            }).join("")
          : "");
    } catch (err) {
      showToast("AI Assistant error: " + err.message, "error");
    } finally {
      btn.disabled = false;
    }
  }

  async function loadMlopsOverview() {
    const data = await fetchJson("/api/mlops/overview?limit=20");
    renderMlopsOverview(data);
  }

  function renderMlopsOverview(data) {
    const readiness = data.readiness || {};
    $("mlopsKpis").innerHTML =
      '<div class="kpi-card"><div class="kpi-label">Experiments</div><div class="kpi-val">' + data.total_experiments + '</div><div class="muted">SQLite tracked</div></div>' +
      '<div class="kpi-card"><div class="kpi-label">Total Runs</div><div class="kpi-val">' + data.total_runs + '</div><div class="muted">Persisted evals</div></div>' +
      '<div class="kpi-card"><div class="kpi-label">Avg Score</div><div class="kpi-val">' + Number(data.avg_score || 0).toFixed(1) + '</div><div class="muted">Quality (0-100)</div></div>' +
      '<div class="kpi-card"><div class="kpi-label">Avg Latency</div><div class="kpi-val">' + Number(data.avg_latency_ms || 0).toFixed(1) + ' ms</div>' +
      '<div class="muted">MLflow: ' + (readiness.mlflow_running ? "Online" : "Offline") + "</div></div>";

    const runs = data.recent_runs || [];
    const wrap = $("mlopsRunsTableWrap");
    if (!runs.length) {
      wrap.innerHTML = '<p class="muted">No evaluation runs recorded yet. Click "Run Local Benchmark" above.</p>';
      return;
    }
    const maxLat = Math.max(20, runs.reduce(function (m, r) { return Math.max(m, Number(r.latency_ms) || 0); }, 0));
    wrap.innerHTML =
      "<table><thead><tr><th>Run</th><th>Experiment</th><th>Model / Provider</th><th>Score</th><th>Latency</th><th>Timestamp</th></tr></thead><tbody>" +
      runs.map(function (r) {
        const sc = Math.max(0, Math.min(100, Number(r.score) || 0));
        const lat = Number(r.latency_ms) || 0;
        const latPct = Math.min(100, Math.round((lat / maxLat) * 100));
        const scCls = sc >= 80 ? "ok" : (sc >= 60 ? "warn" : "bad");
        return "<tr>" +
          "<td><strong>#" + r.id + "</strong></td>" +
          "<td><code>" + escapeHtml(r.experiment_name) + "</code>" +
          '<div class="muted" style="font-size:0.74rem;max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">' +
          escapeHtml(r.prompt_preview) + "</div></td>" +
          "<td><code>" + escapeHtml(r.model_name) + '</code> <span class="pill">' + escapeHtml(r.provider) + "</span></td>" +
          '<td><div class="inline-meter"><div class="bar-track"><div class="bar-fill ' + scCls + '" style="width:' + sc + '%"></div></div><strong>' + sc.toFixed(1) + "</strong></div></td>" +
          '<td><div class="inline-meter"><div class="bar-track"><div class="bar-fill" style="width:' + latPct + '%"></div></div><span>' + lat.toFixed(1) + "ms</span></div></td>" +
          '<td style="font-family:var(--mono);font-size:0.74rem;">' + escapeHtml(fmtTime(r.created_at)) + "</td>" +
          "</tr>";
      }).join("") +
      "</tbody></table>";
  }

  async function runBenchmark() {
    const btn = $("runBenchmarkBtn");
    btn.disabled = true;
    try {
      const data = await fetchJson("/api/mlops/benchmark", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          experiment_name: ($("benchExpName").value || "").trim() || "pocketshift-devops-eval",
          prompt: ($("benchPrompt").value || "").trim() || null,
          provider: $("benchProvider").value,
        }),
      });
      if (data.overview) renderMlopsOverview(data.overview);
      const prev = $("benchLatestPreview");
      prev.classList.remove("hidden");
      prev.innerHTML =
        "<strong>Recorded Run #" + data.run.id + "</strong> &bull; Score: <strong>" + data.run.score +
        "</strong> &bull; Latency: <strong>" + data.run.latency_ms + " ms</strong>" +
        '<div class="muted" style="margin-top:6px;">' + escapeHtml(data.answer_preview) + "</div>";
      showToast("Benchmark Run #" + data.run.id + " recorded (" + data.run.score + " pts)");
      loadEvents();
    } catch (err) {
      showToast("Benchmark failed: " + err.message, "error");
    } finally {
      btn.disabled = false;
    }
  }

  /* ---------- Ctrl+K Command Palette ---------- */
  const COMMANDS = [
    { label: "Go to Developer: Overview & Topology", hint: "view:dev", run: function () { switchPerspective("dev", "sec-overview"); } },
    { label: "Go to Developer: Workspace Intelligence", hint: "view:workspace", run: function () { switchPerspective("dev", "sec-workspace"); } },
    { label: "Go to Developer: App Scaffolder & Blueprints", hint: "view:scaffolder", run: function () { switchPerspective("dev", "sec-scaffolder"); } },
    { label: "Go to Developer: OperatorHub & Cloud Lab", hint: "view:catalog", run: function () { switchPerspective("dev", "sec-catalog"); } },
    { label: "Go to Admin / Ops: DevSecOps Auditor", hint: "view:audit", run: function () { switchPerspective("admin", "sec-audit"); } },
    { label: "Go to Admin / Ops: Incident RCA", hint: "view:rca", run: function () { switchPerspective("admin", "sec-rca"); } },
    { label: "Go to Admin / Ops: Live Timeline", hint: "view:timeline", run: function () { switchPerspective("admin", "sec-timeline"); } },
    { label: "Go to AI & MLOps: AI Hub & Assistant", hint: "view:ai", run: function () { switchPerspective("ai", "sec-ai-hub"); } },
    { label: "Go to AI & MLOps: Benchmark Tracker", hint: "view:mlops", run: function () { switchPerspective("ai", "sec-mlops"); } },
    { label: "Action: Run Security & Reliability Audit", hint: "POST /api/audit", run: function () { switchPerspective("admin", "sec-audit"); runAudit(); } },
    { label: "Action: Run Local MLOps Benchmark", hint: "POST /api/mlops/benchmark", run: function () { switchPerspective("ai", "sec-mlops"); runBenchmark(); } },
    { label: "Action: Simulate CrashLoopBackOff RCA", hint: "POST /api/diagnose", run: function () { switchPerspective("admin", "sec-rca"); runDiagnose("CrashLoopBackOff"); } },
    { label: "Action: Toggle Dark / Light Theme", hint: "theme", run: function () {
      const cur = document.documentElement.getAttribute("data-theme") || "dark";
      applyTheme(cur === "dark" ? "light" : "dark");
    } },
    { label: "Copy CLI: ./pocketshift audit", hint: "clipboard", run: function () { copyText("./pocketshift audit", "Copied CLI command"); } },
    { label: "Copy CLI: ./pocketshift catalog list", hint: "clipboard", run: function () { copyText("./pocketshift catalog list", "Copied CLI command"); } },
    { label: "Copy CLI: ./pocketshift mlops-demo", hint: "clipboard", run: function () { copyText("./pocketshift mlops-demo", "Copied CLI command"); } },
    { label: "Copy CLI: ./pocketshift status", hint: "clipboard", run: function () { copyText("./pocketshift status", "Copied CLI command"); } },
  ];

  function openCmdPalette() {
    $("cmdModal").classList.remove("hidden");
    const inp = $("cmdInput");
    inp.value = "";
    renderCmdList("");
    setTimeout(function () { inp.focus(); }, 20);
  }

  function closeCmdPalette() {
    $("cmdModal").classList.add("hidden");
  }

  function renderCmdList(query) {
    const q = (query || "").trim().toLowerCase();
    state.cmdFiltered = COMMANDS.filter(function (c) {
      return !q || c.label.toLowerCase().indexOf(q) !== -1 || c.hint.toLowerCase().indexOf(q) !== -1;
    });
    state.cmdActiveIdx = 0;
    const list = $("cmdList");
    if (!state.cmdFiltered.length) {
      list.innerHTML = '<div class="muted" style="padding:12px;">No matching commands.</div>';
      return;
    }
    list.innerHTML = state.cmdFiltered.map(function (c, i) {
      return '<button class="cmd-item' + (i === 0 ? " active" : "") + '" data-cmd-idx="' + i + '" type="button">' +
        "<span>" + escapeHtml(c.label) + "</span><small>" + escapeHtml(c.hint) + "</small></button>";
    }).join("");
    list.querySelectorAll(".cmd-item").forEach(function (btn) {
      btn.addEventListener("click", function () {
        const idx = Number(btn.getAttribute("data-cmd-idx"));
        executeCmd(idx);
      });
    });
  }

  function executeCmd(idx) {
    const item = state.cmdFiltered[idx];
    closeCmdPalette();
    if (item && typeof item.run === "function") item.run();
  }

  /* ---------- Global Wiring & Refresh ---------- */
  async function refreshAll() {
    await Promise.allSettled([
      loadOverview(),
      loadSystemInfo(),
      loadTopology(),
      loadWorkspaceSummary(),
      loadTemplates(),
      loadCatalog(),
      loadCloudStatus(),
    ]);
    if (state.perspective === "admin") {
      await Promise.allSettled([loadAuditHistory(), loadDiagnosisHistory(), loadEvents()]);
    } else if (state.perspective === "ai") {
      await Promise.allSettled([loadAiStatus(), loadMlopsOverview()]);
    }
  }

  function bindEvents() {
    document.querySelectorAll("[data-switch-persp]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        switchPerspective(btn.getAttribute("data-switch-persp"));
      });
    });

    document.querySelectorAll(".nav-item").forEach(function (btn) {
      btn.addEventListener("click", function () {
        switchPerspective(btn.getAttribute("data-perspective"), btn.getAttribute("data-target"));
      });
    });

    $("mobileMenuBtn").addEventListener("click", function () {
      $("sidebar").classList.toggle("open");
    });

    $("themeToggleBtn").addEventListener("click", function () {
      const cur = document.documentElement.getAttribute("data-theme") || "dark";
      applyTheme(cur === "dark" ? "light" : "dark");
    });

    $("refreshAllBtn").addEventListener("click", function () {
      refreshAll().then(function () { showToast("Refreshed workbench status"); });
    });
    $("refreshWorkspaceBtn").addEventListener("click", loadWorkspaceSummary);

    $("dismissQuickstartBtn").addEventListener("click", function () {
      localStorage.setItem("pocketshift-quickstart-dismissed", "1");
      $("quickstartBanner").classList.add("hidden");
    });
    $("qsInspectBtn").addEventListener("click", function () {
      switchPerspective("dev", "sec-workspace");
      loadWorkspaceSummary();
    });
    $("qsAuditBtn").addEventListener("click", function () {
      switchPerspective("admin", "sec-audit");
      runAudit();
    });
    $("qsDemoBtn").addEventListener("click", function () {
      switchPerspective("admin", "sec-rca");
      runDiagnose("CrashLoopBackOff");
    });

    $("scaffoldRunBtn").addEventListener("click", runScaffold);
    $("blueprintRunBtn").addEventListener("click", runBlueprints);
    $("copyBlueprintFileBtn").addEventListener("click", function () {
      if (state.blueprints && state.activeBlueprintFile) {
        copyText(state.blueprints.files[state.activeBlueprintFile], "Copied " + state.activeBlueprintFile);
      }
    });

    $("catalogFilters").querySelectorAll(".filter-pill").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.catalogFilter = btn.getAttribute("data-cat-filter");
        $("catalogFilters").querySelectorAll(".filter-pill").forEach(function (b) { b.classList.remove("active"); });
        btn.classList.add("active");
        renderCatalog();
      });
    });

    $("runAuditBtn").addEventListener("click", runAudit);
    $("refreshAuditHistoryBtn").addEventListener("click", loadAuditHistory);
    $("downloadAuditMdBtn").addEventListener("click", function () {
      const aid = state.currentAudit && (state.currentAudit.audit_id || state.currentAudit.id);
      if (aid) window.location.href = "/api/exports/audit/" + aid + "?format=markdown";
    });

    $("severityFilters").querySelectorAll(".filter-pill").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.severityFilter = btn.getAttribute("data-sev");
        $("severityFilters").querySelectorAll(".filter-pill").forEach(function (b) { b.classList.remove("active"); });
        btn.classList.add("active");
        renderFindingsTable();
      });
    });

    $("findingSearchInput").addEventListener("input", function (ev) {
      state.findingSearch = ev.target.value || "";
      renderFindingsTable();
    });

    document.querySelectorAll(".scenario-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        runDiagnose(btn.getAttribute("data-scenario"));
      });
    });

    $("diagnoseCustomBtn").addEventListener("click", function () {
      const logs = ($("customLogs").value || "").trim();
      if (!logs) {
        showToast("Paste container or cluster logs first, or click a quick scenario.", "warn");
        return;
      }
      runDiagnose("", logs);
    });
    $("copyRunbookBtn").addEventListener("click", function () {
      if (state.currentDiagnosis) copyText(state.currentDiagnosis.markdown_runbook, "Copied Markdown runbook");
    });
    $("exportDiagMdBtn").addEventListener("click", function () {
      const did = state.currentDiagnosis && (state.currentDiagnosis.diagnosis_id || state.currentDiagnosis.id);
      if (did) window.location.href = "/api/exports/diagnosis/" + did + "?format=markdown";
    });
    $("refreshDiagHistoryBtn").addEventListener("click", loadDiagnosisHistory);

    $("eventCategoryFilters").querySelectorAll(".filter-pill").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.eventCategoryFilter = btn.getAttribute("data-evt-cat") || "";
        $("eventCategoryFilters").querySelectorAll(".filter-pill").forEach(function (b) { b.classList.remove("active"); });
        btn.classList.add("active");
        loadEvents();
      });
    });

    $("refreshAiStatusBtn").addEventListener("click", loadAiStatus);
    document.querySelectorAll("[data-ai-prompt]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        $("aiQuestionInput").value = btn.getAttribute("data-ai-prompt");
        askAiAssistant();
      });
    });
    $("aiAskBtn").addEventListener("click", askAiAssistant);
    $("refreshMlopsBtn").addEventListener("click", loadMlopsOverview);
    $("runBenchmarkBtn").addEventListener("click", runBenchmark);

    $("cmdPaletteBtn").addEventListener("click", openCmdPalette);
    $("openCmdPaletteSide").addEventListener("click", openCmdPalette);
    $("closeCmdBtn").addEventListener("click", closeCmdPalette);
    $("cmdModal").addEventListener("click", function (ev) {
      if (ev.target === $("cmdModal")) closeCmdPalette();
    });
    $("cmdInput").addEventListener("input", function (ev) {
      renderCmdList(ev.target.value);
    });
    $("cmdInput").addEventListener("keydown", function (ev) {
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        state.cmdActiveIdx = Math.min(state.cmdFiltered.length - 1, state.cmdActiveIdx + 1);
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        state.cmdActiveIdx = Math.max(0, state.cmdActiveIdx - 1);
      } else if (ev.key === "Enter") {
        ev.preventDefault();
        executeCmd(state.cmdActiveIdx);
        return;
      } else if (ev.key === "Escape") {
        closeCmdPalette();
        return;
      }
      $("cmdList").querySelectorAll(".cmd-item").forEach(function (el, idx) {
        el.classList.toggle("active", idx === state.cmdActiveIdx);
      });
    });

    document.addEventListener("keydown", function (ev) {
      if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {
        ev.preventDefault();
        if ($("cmdModal").classList.contains("hidden")) openCmdPalette();
        else closeCmdPalette();
      } else if (ev.key === "Escape" && !$("cmdModal").classList.contains("hidden")) {
        closeCmdPalette();
      }
    });

    // Global copy delegation
    document.addEventListener("click", function (ev) {
      const btn = ev.target && ev.target.closest ? ev.target.closest("[data-copy-val]") : null;
      if (btn) {
        copyText(btn.getAttribute("data-copy-val"), "Copied");
      }
    });
  }

  async function submitAuthLogin() {
    const username = ($("authUser").value || "").trim() || "admin";
    const password = $("authPass").value || "";
    const errEl = $("authError");
    if (errEl) errEl.textContent = "";
    try {
      await fetchJson("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: username, password: password }),
      });
      $("authModal").classList.add("hidden");
      $("authPass").value = "";
      showToast("Signed in as " + username);
      await refreshAll();
      connectSse();
    } catch (err) {
      if (errEl) errEl.textContent = err.message || "Login failed";
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    initTheme();
    initQuickstart();
    bindEvents();
    if ($("authSubmitBtn")) {
      $("authSubmitBtn").addEventListener("click", submitAuthLogin);
    }
    if ($("authPass")) {
      $("authPass").addEventListener("keydown", function (ev) {
        if (ev.key === "Enter") submitAuthLogin();
      });
    }
    fetchJson("/api/auth/me").then(function () {
      refreshAll();
      connectSse();
    }).catch(function () {
      if ($("authModal")) $("authModal").classList.remove("hidden");
    });
  });
})();
