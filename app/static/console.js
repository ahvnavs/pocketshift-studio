/* PocketShift v2.0 Console Controller & Pure-SVG Visualization Toolkit */
(function () {
  "use strict";

  const state = {
    user: null,
    perspective: "dev",
    overview: null,
    systemInfo: null,
    topology: null,
    integrations: null,
    selectedNodeId: "control-plane",
    catalog: null,
    catalogFilter: "all",
    cloud: null,
    templates: [],
    selectedTemplate: "python-fastapi",
    blueprints: null,
    activeBlueprintFile: null,
    currentAudit: null,
    auditHistory: [],
    severityFilter: "ALL",
    findingSearch: "",
    currentDiagnosis: null,
    obsRange: "15m",
    obsAutoRefresh: true,
    obsTimerId: null,
    logLevel: "ALL",
    logComponent: "",
    logSearch: "",
    visibleLogs: [],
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

  const RBAC_MATRIX = [
    { capability: "Inspect Topology, Catalog, Cloud Lab & Integrations", admin: true, dev: true, viewer: true },
    { capability: "View Observability Metrics, Structured Logs & SSE", admin: true, dev: true, viewer: true },
    { capability: "View Audit/Diagnosis History & Download Exports", admin: true, dev: true, viewer: true },
    { capability: "Scaffold Workloads & Generate IaC Blueprints", admin: true, dev: true, viewer: false },
    { capability: "Execute DevSecOps Policy Scans (POST /api/audit)", admin: true, dev: true, viewer: false },
    { capability: "Run Incident RCA & MLOps AI Benchmarks", admin: true, dev: true, viewer: false },
    { capability: "Provision & Revoke IAM Users (/api/auth/users)", admin: true, dev: false, viewer: false },
  ];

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

  function fmtTime(iso) {
    if (!iso) return "";
    return String(iso).replace("T", " ").replace("Z", " UTC").slice(0, 23);
  }

  function fmtShortTime(iso) {
    if (!iso) return "";
    const s = String(iso);
    const tIdx = s.indexOf("T");
    return tIdx !== -1 ? s.slice(tIdx + 1, tIdx + 9) : s.slice(0, 10);
  }

  /* ---------- Global Authentication Gate & Session Lifecycle ---------- */
  function showAuthGate(message) {
    stopObsAutoRefresh();
    if (state.sseSource) {
      state.sseSource.close();
      state.sseSource = null;
    }
    const gate = $("authGate");
    const shell = $("appShell");
    if (shell) shell.classList.add("hidden");
    if (gate) gate.classList.remove("hidden");
    if ($("authError")) $("authError").textContent = message || "";
    setTimeout(function () {
      const pass = $("authPass");
      if (pass) pass.focus();
    }, 30);
  }

  function showAuthenticatedShell(user) {
    state.user = user;
    const gate = $("authGate");
    const shell = $("appShell");
    if (gate) gate.classList.add("hidden");
    if (shell) shell.classList.remove("hidden");
    applyRbacUi();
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
      if (resp.status === 401 && url !== "/api/auth/login") {
        state.user = null;
        showAuthGate("Session expired. Sign in again to continue.");
      }
      const msg = (data && data.error && data.error.message) || ("HTTP " + resp.status);
      throw new Error(msg);
    }
    return data;
  }

  function userRole() {
    return (state.user && state.user.role) || "viewer";
  }

  function canMutate() {
    const r = userRole();
    return r === "cluster-admin" || r === "developer";
  }

  function isClusterAdmin() {
    return userRole() === "cluster-admin";
  }

  function applyRbacUi() {
    const role = userRole();
    const uname = (state.user && state.user.username) || "unknown";

    if ($("authUsernameLabel")) $("authUsernameLabel").textContent = uname;
    const badge = $("authRoleBadge");
    if (badge) {
      badge.textContent = role;
      badge.className = "role-pill role-" + role;
    }
    if ($("iamRoleStatusBadge")) {
      $("iamRoleStatusBadge").textContent = "Active Role: " + role;
      $("iamRoleStatusBadge").className = "pill " + (isClusterAdmin() ? "ok-pill" : "warn-pill");
    }
    if ($("navIamLock")) {
      $("navIamLock").classList.toggle("hidden", isClusterAdmin());
    }

    const readOnly = !canMutate();
    const lockTip = "Read-only role (viewer): mutating actions require developer or cluster-admin";
    [
      "scaffoldRunBtn",
      "blueprintRunBtn",
      "runAuditBtn",
      "diagnoseCustomBtn",
      "aiAskBtn",
      "runBenchmarkBtn",
      "qsAuditBtn",
      "qsDemoBtn",
    ].forEach(function (id) {
      const el = $(id);
      if (!el) return;
      el.disabled = readOnly;
      el.classList.toggle("rbac-locked", readOnly);
      if (readOnly) el.setAttribute("title", lockTip);
      else el.removeAttribute("title");
    });

    document.querySelectorAll(".scenario-btn").forEach(function (btn) {
      btn.disabled = readOnly;
      btn.classList.toggle("rbac-locked", readOnly);
      if (readOnly) btn.setAttribute("title", lockTip);
      else btn.removeAttribute("title");
    });

    const adminOnly = !isClusterAdmin();
    const adminTip = "Restricted to cluster-admin role";
    ["iamNewUser", "iamNewPass", "iamNewRole", "iamCreateUserBtn", "refreshUsersBtn"].forEach(function (id) {
      const el = $(id);
      if (!el) return;
      el.disabled = adminOnly;
      el.classList.toggle("rbac-locked", adminOnly);
      if (adminOnly) el.setAttribute("title", adminTip);
      else el.removeAttribute("title");
    });

    const notice = $("iamAccessNotice");
    if (notice) {
      if (adminOnly) {
        notice.classList.remove("hidden");
        notice.innerHTML = "<strong>RBAC Restricted View:</strong> Signed in as <code>" + escapeHtml(role) +
          "</code>. User directory provisioning and revocation require the <code>cluster-admin</code> role.";
      } else {
        notice.classList.add("hidden");
        notice.innerHTML = "";
      }
    }
    renderPermissionsMatrix();
  }

  async function submitAuthLogin() {
    const username = ($("authUser").value || "").trim() || "admin";
    const password = $("authPass").value || "";
    const errEl = $("authError");
    const btn = $("authSubmitBtn");
    if (errEl) errEl.textContent = "";
    if (!password) {
      if (errEl) errEl.textContent = "Password is required.";
      return;
    }
    if (btn) btn.disabled = true;
    try {
      const res = await fetchJson("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: username, password: password }),
      });
      $("authPass").value = "";
      showAuthenticatedShell(res.user || { username: username, role: "viewer" });
      showToast("Signed in as " + username + " (" + (res.user && res.user.role ? res.user.role : "session") + ")");
      await refreshAll();
      connectSse();
    } catch (err) {
      if (errEl) errEl.textContent = err.message || "Authentication failed.";
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function submitAuthLogout() {
    try {
      await fetchJson("/api/auth/logout", { method: "POST" });
    } catch (_err) {
      // Proceed to clear local UI session regardless
    }
    state.user = null;
    showAuthGate("Signed out. Enter credentials to start a new session.");
  }

  /* ---------- Quickstart & Progress Rings ---------- */
  function initQuickstart() {
    if (localStorage.getItem("pocketshift-quickstart-dismissed") === "1") {
      const banner = $("quickstartBanner");
      if (banner) banner.classList.add("hidden");
    }
  }

  function setRingProgress(elId, score) {
    const el = $(elId);
    if (!el) return;
    const clamped = Math.max(0, Math.min(100, Number(score) || 0));
    const circ = 314.16;
    el.style.strokeDashoffset = String(circ * (1 - clamped / 100));
    if (clamped >= 85) el.style.stroke = "var(--emerald)";
    else if (clamped >= 60) el.style.stroke = "var(--amber)";
    else el.style.stroke = "var(--rose)";
  }

  /* ---------- Navigation & Perspectives ---------- */
  function firstTargetFor(persp) {
    if (persp === "admin") return "sec-observability";
    if (persp === "ai") return "sec-ai-hub";
    return "sec-overview";
  }

  function switchPerspective(persp, targetId) {
    state.perspective = persp;
    document.querySelectorAll(".perspective-view").forEach(function (v) {
      v.classList.toggle("active", v.id === "view-" + persp);
    });
    document.querySelectorAll(".persp-btn").forEach(function (b) {
      b.classList.toggle("active", b.getAttribute("data-switch-persp") === persp);
    });
    const activeTarget = targetId || firstTargetFor(persp);
    document.querySelectorAll(".nav-item").forEach(function (n) {
      n.classList.toggle("active", n.getAttribute("data-target") === activeTarget);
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
      loadObservabilityMetrics();
      loadObservabilityLogs();
      loadEvents();
      loadAuditHistory();
      loadDiagnosisHistory();
      loadIntegrations();
      if (isClusterAdmin()) loadIamUsers();
      startObsAutoRefresh();
    } else {
      stopObsAutoRefresh();
      if (persp === "ai") {
        loadAiStatus();
        loadMlopsOverview();
      }
    }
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
      BLANK: "Blank workspace detected. Use Workloads & Scaffolder or './pocketshift new-app' to generate a clean starter in .pocketshift/.",
      EXISTING_PROJECT: "Existing repository detected (mounted read-only at /workspace:ro). All scans & scaffolds leave your source untouched.",
      ACTIVE_ENV: "Active container/cluster environment detected. Inspect live topology, observability telemetry, and policy scans.",
    };
    $("stateDetail").textContent = stateHints[data.env_state] || "Control plane ready.";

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
    const dbLabel = db.healthy ? ((db.backend || "sqlite") + " v" + (db.schema_version || 3)) : "db-err";
    pill.textContent = "Host: " + hostLabel + " | DB: " + dbLabel;
  }

  /* ---------- Pure-SVG Visualization 1: Architecture & Auto-Wiring Topology ---------- */
  function normalizeTopoId(rawId) {
    const map = {
      "postgresql": "postgres",
      "localstack": "aws-mock",
      "localstack-s3": "aws-mock",
      "azurite": "azure-mock",
      "ollama": "ollama-ai",
      "sqlite": "sqlite-db",
    };
    return map[rawId] || rawId;
  }

  async function loadTopology() {
    const results = await Promise.allSettled([
      fetchJson("/api/topology"),
      fetchJson("/api/integrations"),
    ]);
    const topoData = results[0].status === "fulfilled" ? results[0].value : { nodes: [], edges: [] };
    const integData = results[1].status === "fulfilled" ? results[1].value : null;
    if (integData) state.integrations = integData;

    const dbInfo = (state.overview && state.overview.db) || (state.systemInfo && state.systemInfo.db);
    const nodes = (topoData.nodes || []).slice();
    const edges = (topoData.edges || []).map(function (e) {
      return { from: normalizeTopoId(e.from), to: normalizeTopoId(e.to), label: e.label || "", wired: true };
    });

    if (dbInfo && !nodes.some(function (n) { return n.id === "sqlite-db"; })) {
      nodes.push({
        id: "sqlite-db",
        label: "SQLite v" + (dbInfo.schema_version || 3),
        group: "core",
        status: dbInfo.healthy ? "healthy" : "degraded",
        ram_cap: "embedded",
        port: null,
        version: "v" + (dbInfo.schema_version || 3),
        db_path: dbInfo.sqlite_path,
      });
    }

    // Annotate version tags from catalog & integrations
    const svcLookup = {};
    if (state.catalog && state.catalog.services) {
      state.catalog.services.forEach(function (s) { svcLookup[s.id] = s; });
    }
    const integLookup = {};
    if (integData && integData.services) {
      integData.services.forEach(function (s) { integLookup[normalizeTopoId(s.id)] = s; });
    }

    nodes.forEach(function (n) {
      const catSvc = svcLookup[n.id];
      const intSvc = integLookup[n.id];
      if (!n.version && catSvc && catSvc.version) n.version = catSvc.version;
      if (!n.version && intSvc && intSvc.version) n.version = intSvc.version;
      if (!n.image && catSvc && catSvc.image) n.image = catSvc.image;
      if (!n.port && catSvc && catSvc.host_port) n.port = catSvc.host_port;
      if (intSvc) {
        n.internal_endpoint = intSvc.internal_endpoint;
        n.host_endpoint = intSvc.host_endpoint;
        n.enabled_in_stack = intSvc.enabled;
      }
    });

    // Merge auto-wiring links from /api/integrations
    if (integData && Array.isArray(integData.links)) {
      integData.links.forEach(function (lnk) {
        const fromId = normalizeTopoId(lnk.from);
        const toId = normalizeTopoId(lnk.to);
        if (fromId === "workloads") {
          const apps = nodes.filter(function (n) { return n.group === "app"; });
          apps.forEach(function (ap) {
            edges.push({ from: ap.id, to: toId, label: lnk.protocol || "wired", wired: true });
          });
          return;
        }
        const exists = edges.some(function (e) { return e.from === fromId && e.to === toId; });
        if (!exists) {
          edges.push({ from: fromId, to: toId, label: lnk.protocol || "wired", wired: lnk.status === "wired" });
        }
      });
    }

    state.topology = { nodes: nodes, edges: edges };
    $("topologyCountPill").textContent = nodes.length + " nodes \u2022 " + edges.length + " links";
    renderTopologySvg();
    inspectTopologyNode(state.selectedNodeId);
  }

  function nodeColor(node) {
    if (node.locked) return "var(--violet)";
    if (node.status === "healthy" || node.status === "running") return "var(--emerald)";
    if (node.group === "app") return "var(--sky)";
    return "var(--text-dim)";
  }

  function drawNodeShapeSvg(shapeKind, cx, cy, w, h, strokeColor) {
    const x = cx - w / 2;
    const y = cy - h / 2;
    if (shapeKind === "hexagon") {
      const dx = 14;
      const pts = [
        (x + dx) + "," + y,
        (x + w - dx) + "," + y,
        (x + w) + "," + cy,
        (x + w - dx) + "," + (y + h),
        (x + dx) + "," + (y + h),
        x + "," + cy,
      ].join(" ");
      return '<polygon class="node-shape" points="' + pts + '" fill="var(--surface-2)" stroke="' + strokeColor + '" stroke-width="1.6" />';
    }
    if (shapeKind === "diamond") {
      const pts = [
        cx + "," + (y - 3),
        (x + w + 4) + "," + cy,
        cx + "," + (y + h + 3),
        (x - 4) + "," + cy,
      ].join(" ");
      return '<polygon class="node-shape" points="' + pts + '" fill="var(--surface-2)" stroke="' + strokeColor + '" stroke-width="1.5" />';
    }
    if (shapeKind === "cylinder") {
      const rx = w / 2;
      const ry = 7;
      const topY = y + ry;
      const botY = y + h - ry;
      return '<g class="node-shape">' +
        '<path d="M ' + x + " " + topY + " L " + x + " " + botY + " A " + rx + " " + ry + " 0 0 0 " + (x + w) + " " + botY +
        " L " + (x + w) + " " + topY + ' Z" fill="var(--surface-2)" stroke="' + strokeColor + '" stroke-width="1.5" />' +
        '<ellipse cx="' + cx + '" cy="' + topY + '" rx="' + rx + '" ry="' + ry + '" fill="var(--surface-3)" stroke="' + strokeColor + '" stroke-width="1.4" />' +
        "</g>";
    }
    return '<rect class="node-shape" x="' + x + '" y="' + y + '" width="' + w + '" height="' + h +
      '" rx="10" fill="var(--surface-2)" stroke="' + strokeColor + '" stroke-width="1.4" />';
  }

  function shapeKindForNode(n) {
    if (n.id === "control-plane") return "hexagon";
    if (n.id === "sqlite-db" || n.id === "postgres") return "cylinder";
    if (n.group === "observability") return "diamond";
    return "rect";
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
    const topPositions = {
      "prometheus": { x: 145, y: 74 },
      "grafana": { x: 145, y: 185 },
      "control-plane": { x: 450, y: 122 },
      "sqlite-db": { x: 750, y: 72 },
    };
    coreNodes.forEach(function (n, idx) {
      pos[n.id] = topPositions[n.id] || { x: 450 + (idx % 2 === 0 ? -150 : 150), y: 65 + idx * 55 };
    });

    appNodes.forEach(function (n, idx) {
      pos[n.id] = { x: 750, y: 150 + idx * 58 };
    });

    const catCount = Math.max(1, catNodes.length);
    const marginX = 82;
    const spanX = 900 - marginX * 2;
    catNodes.forEach(function (n, idx) {
      const x = catCount === 1 ? 450 : marginX + (spanX * idx) / (catCount - 1);
      const y = idx % 2 === 0 ? 302 : 362;
      pos[n.id] = { x: x, y: y };
    });

    const nodeW = 152;
    const nodeH = 48;
    let out =
      "<defs>" +
      '<marker id="topoArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">' +
      '<path d="M 0 1.5 L 8 5 L 0 8.5 z" fill="rgba(56,189,248,0.75)" /></marker>' +
      "</defs>";

    // Layer labels
    out += '<text x="16" y="20" fill="var(--text-dim)" font-size="10" font-family="var(--mono)">OBSERVABILITY &amp; CORE CONTROL PLANE</text>';
    out += '<text x="16" y="256" fill="var(--text-dim)" font-size="10" font-family="var(--mono)">ON-DEMAND SERVICE CATALOG &amp; CLOUD / AI STACK</text>';

    // Directional wiring lines
    edges.forEach(function (e) {
      const a = pos[e.from];
      const b = pos[e.to];
      if (!a || !b) return;
      const mx = (a.x + b.x) / 2;
      const my = (a.y + b.y) / 2 - 14;
      const cls = e.wired ? "topo-edge wired" : "topo-edge";
      out += '<path class="' + cls + '" d="M ' + a.x + " " + a.y + " Q " + mx + " " + my + " " + b.x + " " + b.y +
        '" marker-end="url(#topoArrow)" />';
      if (e.label) {
        out += '<text x="' + mx + '" y="' + (my + 2) + '" text-anchor="middle" fill="var(--text-muted)" font-size="9" font-family="var(--mono)">' +
          escapeHtml(e.label) + "</text>";
      }
    });

    // Nodes with geometric shapes + pinned image version badge
    nodes.forEach(function (n) {
      const p = pos[n.id];
      if (!p) return;
      const w = n.id === "control-plane" ? 176 : nodeW;
      const h = nodeH;
      const x = p.x - w / 2;
      const y = p.y - h / 2;
      const color = nodeColor(n);
      const selCls = state.selectedNodeId === n.id ? " selected" : "";
      const shape = shapeKindForNode(n);
      const stroke = state.selectedNodeId === n.id ? "var(--sky)" : "rgba(148,163,184,0.34)";
      const subMeta = (n.port ? ":" + n.port : n.status) + (n.ram_cap ? " \u2022 " + n.ram_cap : "");

      out += '<g class="topo-node' + selCls + '" data-node-id="' + escapeHtml(n.id) + '">';
      out += drawNodeShapeSvg(shape, p.x, p.y, w, h, stroke);
      out += '<circle cx="' + (x + 16) + '" cy="' + (y + 17) + '" r="4.2" fill="' + color + '" />';
      out += '<text x="' + (x + 25) + '" y="' + (y + 20) + '" fill="var(--text)" font-size="10.8" font-weight="700">' +
        escapeHtml(String(n.label).slice(0, 17)) + "</text>";
      out += '<text x="' + (x + 14) + '" y="' + (y + 36) + '" fill="var(--text-muted)" font-size="9" font-family="var(--mono)">' +
        escapeHtml(subMeta.slice(0, 22)) + "</text>";

      if (n.version) {
        const tagTxt = String(n.version).slice(0, 10);
        const tagW = Math.max(36, tagTxt.length * 6 + 10);
        out += '<rect x="' + (x + w - tagW - 4) + '" y="' + (y - 7) + '" width="' + tagW +
          '" height="14" rx="7" fill="var(--bg)" stroke="rgba(56,189,248,0.45)" stroke-width="1" />';
        out += '<text x="' + (x + w - tagW / 2 - 4) + '" y="' + (y + 3) +
          '" text-anchor="middle" fill="var(--sky)" font-size="8.2" font-family="var(--mono)">' + escapeHtml(tagTxt) + "</text>";
      }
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

    // Match relevant wired env vars
    const envHints = [];
    const envList = (state.integrations && state.integrations.env_vars) || [];
    const prefixMap = {
      "postgres": ["POSTGRES_", "DATABASE_URL"],
      "redis": ["REDIS_"],
      "aws-mock": ["AWS_"],
      "azure-mock": ["AZURE_"],
      "ollama-ai": ["OLLAMA_"],
      "mlflow": ["MLFLOW_"],
    };
    const prefixes = prefixMap[node.id] || [];
    envList.forEach(function (ev) {
      if (prefixes.some(function (p) { return ev.name.indexOf(p) === 0; })) {
        envHints.push(ev);
      }
    });

    let cmdBlock = "";
    if (svc && !svc.locked) {
      const cmd = svc.running ? svc.remove_cmd : svc.install_cmd;
      cmdBlock = '<div style="margin-top:6px;"><div class="meta-label">CLI Command</div>' +
        '<div class="copy-cmd-row"><code>' + escapeHtml(cmd) + '</code>' +
        '<button class="btn btn-sm" data-copy-val="' + escapeHtml(cmd) + '" type="button">Copy</button></div></div>';
    } else if (svc && svc.locked) {
      cmdBlock = '<div style="margin-top:6px;"><span class="btn pro-btn btn-sm">Pro Profile ($24)</span></div>';
    }

    drawer.innerHTML =
      '<div class="drawer-title">' + escapeHtml(node.label) + "</div>" +
      '<div class="drawer-kv"><span>Node ID</span><code>' + escapeHtml(node.id) + "</code></div>" +
      '<div class="drawer-kv"><span>Layer</span><strong>' + escapeHtml(node.group) + "</strong></div>" +
      '<div class="drawer-kv"><span>Status</span><strong>' + escapeHtml(node.status) + "</strong></div>" +
      '<div class="drawer-kv"><span>Memory Cap</span><strong>' + escapeHtml(node.ram_cap || "n/a") + "</strong></div>" +
      (node.version ? '<div class="drawer-kv"><span>Pinned Tag</span><code>' + escapeHtml(node.version) + "</code></div>" : "") +
      (node.port ? '<div class="drawer-kv"><span>Host Port</span><code>:' + escapeHtml(node.port) + "</code></div>" : "") +
      (node.internal_endpoint ? '<div class="drawer-kv"><span>Internal DNS</span><code>' + escapeHtml(node.internal_endpoint) + "</code></div>" : "") +
      (node.stack ? '<div class="drawer-kv"><span>Stack</span><code>' + escapeHtml(node.stack) + "</code></div>" : "") +
      (node.db_path ? '<div class="drawer-kv"><span>SQLite Path</span><code>' + escapeHtml(node.db_path) + "</code></div>" : "") +
      (envHints.length
        ? '<div style="margin-top:4px;"><div class="meta-label">Auto-Wired Env (' + envHints.length + ")</div>" +
          envHints.map(function (ev) {
            return '<div class="muted" style="font-size:0.73rem;"><code>' + escapeHtml(ev.name) + "</code> = " + escapeHtml(ev.value_masked) + "</div>";
          }).join("") + "</div>"
        : "") +
      '<div style="margin-top:4px;"><div class="meta-label">Wiring Connections (' + conns.length + ")</div>" +
      (conns.length
        ? conns.map(function (c) {
            return '<div class="muted" style="font-size:0.75rem;">' + escapeHtml(c.from + " \u2192 " + c.to + (c.label ? " (" + c.label + ")" : "")) + "</div>";
          }).join("")
        : '<div class="muted" style="font-size:0.75rem;">Idle (install via Service Catalog to wire)</div>') +
      "</div>" +
      cmdBlock;
  }

  /* ---------- Pure-SVG Visualization 5: Workspace Composition & Readiness ---------- */
  const COMPOSITION_PALETTE = ["var(--sky)", "var(--indigo)", "var(--emerald)", "var(--violet)", "var(--amber)", "var(--rose)"];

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

    // Stacked Composition Bar
    const entries = Object.entries(data.file_counts_by_type || {}).slice(0, 6);
    const totalTyped = Math.max(1, entries.reduce(function (acc, e) { return acc + e[1]; }, 0));
    $("wsCompositionBar").innerHTML = entries.map(function (e, idx) {
      const pct = ((e[1] / totalTyped) * 100).toFixed(2);
      const color = COMPOSITION_PALETTE[idx % COMPOSITION_PALETTE.length];
      return '<div class="stacked-seg" style="width:' + pct + "%;background:" + color + ';" title="' + escapeHtml(e[0] + ": " + e[1]) + '"></div>';
    }).join("");
    $("wsCompositionLegend").innerHTML = entries.map(function (e, idx) {
      const color = COMPOSITION_PALETTE[idx % COMPOSITION_PALETTE.length];
      const pct = Math.round((e[1] / totalTyped) * 100);
      return '<span class="stacked-legend-item"><i class="stacked-swatch" style="background:' + color + ';"></i>' +
        escapeHtml(e[0]) + " (" + pct + "%)</span>";
    }).join("");

    const maxCount = Math.max(1, entries.reduce(function (m, e) { return Math.max(m, e[1]); }, 1));
    $("wsFileTypes").innerHTML = entries.length
      ? entries.map(function (e) {
          const pct = Math.round((e[1] / maxCount) * 100);
          return '<div class="bar-row"><code>' + escapeHtml(e[0]) + "</code>" +
            '<div class="bar-track"><div class="bar-fill" style="width:' + pct + '%"></div></div>' +
            "<span>" + e[1] + "</span></div>";
        }).join("")
      : '<span class="muted">No files</span>';

    $("wsChecklist").innerHTML = (data.readiness_checks || []).map(function (c) {
      return '<div class="check-row">' +
        '<span class="check-icon ' + (c.passed ? "pass" : "fail") + '">' + (c.passed ? "\u2713" : "!") + "</span>" +
        "<div><strong>" + escapeHtml(c.name) + '</strong> <span class="muted">(' + c.weight + " pts)</span>" +
        '<div class="muted" style="font-size:0.74rem;">' + escapeHtml(c.detail) + "</div></div></div>";
    }).join("");
  }

  /* ---------- Workloads & Scaffolder / IaC & CI/CD Blueprints ---------- */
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
        (data.wired_env_vars && data.wired_env_vars.length
          ? '<div class="muted" style="margin:4px 0;">Auto-wired env: ' +
            data.wired_env_vars.map(function (v) { return "<code>" + escapeHtml(v) + "</code>"; }).join(" ") + "</div>"
          : "") +
        '<div class="meta-label" style="margin-top:8px;">Next Commands</div>' +
        data.next_steps.map(function (step) {
          return '<div class="copy-cmd-row" style="margin-top:4px;"><code>' + escapeHtml(step) + "</code>" +
            '<button class="btn btn-sm" data-copy-val="' + escapeHtml(step) + '" type="button">Copy</button></div>';
        }).join("");
      showToast("Scaffolded " + data.app_name + " into " + data.display_path);
      loadOverview();
      loadTopology();
    } catch (err) {
      showToast("Scaffold error: " + err.message, "error");
    } finally {
      applyRbacUi();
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
      showToast("Generated IaC & CI/CD blueprints in " + data.display_path);
    } catch (err) {
      showToast("Blueprint error: " + err.message, "error");
    } finally {
      applyRbacUi();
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

  /* ---------- Service Catalog & Cloud Emulation ---------- */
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
        ? '<span class="pill err-pill">PRO LOCKED</span>'
        : (svc.running
            ? '<span class="pill ok-pill">Running</span>'
            : '<span class="pill">Idle (0 MB)</span>');
      const actionHtml = svc.locked
        ? '<button class="btn pro-btn btn-sm" data-copy-val="' + escapeHtml(svc.install_cmd) + '" type="button">' +
          escapeHtml(svc.upgrade_cta || "Unlock Pro ($24)") + "</button>"
        : '<div class="copy-cmd-row"><code>' + escapeHtml(cmd) + "</code>" +
          '<button class="btn btn-sm" data-copy-val="' + escapeHtml(cmd) + '" type="button">Copy</button></div>';

      return '<div class="svc-card">' +
        '<div><div class="svc-top"><div><div class="svc-title">' + escapeHtml(svc.name) + "</div>" +
        '<div class="svc-meta">' + escapeHtml(svc.category) + " \u2022 " + escapeHtml(svc.version || "") + " \u2022 RAM " + escapeHtml(svc.ram_limit) + "</div></div>" +
        statusBadge + "</div>" +
        '<p class="muted" style="margin-top:8px;font-size:0.79rem;">' + escapeHtml(svc.description) + "</p></div>" +
        "<div>" + actionHtml + "</div></div>";
    }).join("");
  }

  async function loadCloudStatus() {
    const data = await fetchJson("/api/cloud/status");
    state.cloud = data;
    $("cloudZeroCostBadge").textContent = data.zero_cloud_cost ? "$0 Cloud Spend" : "Cloud Emulation";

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
        '<div class="svc-top"><strong>PostgreSQL &amp; Redis Data Services</strong><span class="pill ok-pill">Community</span></div>' +
        dataSvcs.map(function (ds) {
          return '<div style="margin-top:10px;border-top:1px solid var(--border);padding-top:8px;">' +
            '<div class="svc-top"><strong>' + escapeHtml(ds.name) + "</strong>" +
            '<span class="pill ' + (ds.running ? "ok-pill" : "") + '">' + (ds.running ? "Running" : "Idle") + "</span></div>" +
            '<div class="copy-cmd-row" style="margin-top:6px;"><code>' + escapeHtml(ds.host_connection_string) + "</code>" +
            '<button class="btn btn-sm" data-copy-val="' + escapeHtml(ds.host_connection_string) + '" type="button">Copy URI</button></div>' +
            '<div class="muted" style="margin-top:4px;font-size:0.74rem;">CLI: <code>' + escapeHtml(ds.cli_example) + "</code></div></div>";
        }).join("") +
      "</div>";
  }

  /* ---------- Pure-SVG Visualization 2: Live Time-Series Area/Line Charts ---------- */
  function buildTimeSeriesChartCard(spec, series) {
    const vals = (series && Array.isArray(series.values) && series.values.length) ? series.values : [0];
    const tss = (series && Array.isArray(series.timestamps) && series.timestamps.length) ? series.timestamps : [""];
    const summary = (series && series.summary) || { min: 0, avg: 0, latest: vals[vals.length - 1] };
    const unit = (series && series.unit) || "";
    const gradId = "grad_" + spec.key;

    const w = 440;
    const h = 148;
    const padL = 38;
    const padR = 12;
    const padT = 12;
    const padB = 22;
    const plotW = w - padL - padR;
    const plotH = h - padT - padB;

    const minV = Math.min.apply(null, vals);
    const maxV = Math.max.apply(null, vals);
    const lo = Math.min(0, minV);
    const hi = maxV === lo ? lo + 10 : maxV * 1.12;

    const pts = vals.map(function (v, idx) {
      const x = vals.length === 1 ? padL + plotW / 2 : padL + (plotW * idx) / (vals.length - 1);
      const y = padT + plotH - ((v - lo) / (hi - lo)) * plotH;
      return { x: x, y: y, v: v, ts: tss[idx] || "" };
    });

    const linePath = pts.map(function (p, i) { return (i === 0 ? "M " : "L ") + p.x.toFixed(1) + " " + p.y.toFixed(1); }).join(" ");
    const areaPath = linePath + " L " + pts[pts.length - 1].x.toFixed(1) + " " + (padT + plotH) +
      " L " + pts[0].x.toFixed(1) + " " + (padT + plotH) + " Z";

    let gridSvg = "";
    for (let g = 0; g <= 3; g++) {
      const gy = padT + (plotH * g) / 3;
      const gVal = hi - ((hi - lo) * g) / 3;
      gridSvg += '<line x1="' + padL + '" y1="' + gy.toFixed(1) + '" x2="' + (w - padR) + '" y2="' + gy.toFixed(1) +
        '" stroke="rgba(148,163,184,0.12)" stroke-width="1" />';
      gridSvg += '<text x="' + (padL - 5) + '" y="' + (gy + 3).toFixed(1) +
        '" text-anchor="end" fill="var(--text-dim)" font-size="9" font-family="var(--mono)">' + gVal.toFixed(1) + "</text>";
    }

    const firstLabel = fmtShortTime(tss[0]);
    const lastLabel = fmtShortTime(tss[tss.length - 1]);
    const xLabels =
      '<text x="' + padL + '" y="' + (h - 5) + '" fill="var(--text-dim)" font-size="9" font-family="var(--mono)">' + escapeHtml(firstLabel) + "</text>" +
      '<text x="' + (w - padR) + '" y="' + (h - 5) + '" text-anchor="end" fill="var(--text-dim)" font-size="9" font-family="var(--mono)">' + escapeHtml(lastLabel) + "</text>";

    const dotsSvg = pts.map(function (p, i) {
      return '<circle class="ts-pt" data-pt-idx="' + i + '" cx="' + p.x.toFixed(1) + '" cy="' + p.y.toFixed(1) +
        '" r="3.2" fill="' + spec.color + '" stroke="var(--bg)" stroke-width="1.2" />';
    }).join("");

    const card = document.createElement("div");
    card.className = "chart-card";
    card.innerHTML =
      '<div class="chart-head">' +
        '<div><div class="chart-title">' + escapeHtml(spec.title) + '</div><div class="muted" style="font-size:0.72rem;">' + escapeHtml((series && series.source) || "sqlite") + "</div></div>" +
        '<div class="chart-stats">' +
          "<span>min <strong>" + Number(summary.min || 0).toFixed(1) + "</strong></span>" +
          "<span>avg <strong>" + Number(summary.avg || 0).toFixed(1) + "</strong></span>" +
          "<span>now <strong style=\"color:" + spec.color + ";\">" + Number(summary.latest || 0).toFixed(1) + " " + escapeHtml(unit) + "</strong></span>" +
        "</div>" +
      "</div>" +
      '<div class="chart-svg-wrap">' +
        '<svg class="ts-svg" viewBox="0 0 ' + w + " " + h + '">' +
          "<defs>" +
            '<linearGradient id="' + gradId + '" x1="0" y1="0" x2="0" y2="1">' +
              '<stop offset="0%" stop-color="' + spec.color + '" stop-opacity="0.34" />' +
              '<stop offset="100%" stop-color="' + spec.color + '" stop-opacity="0.01" />' +
            "</linearGradient>" +
          "</defs>" +
          gridSvg +
          '<path d="' + areaPath + '" fill="url(#' + gradId + ')" />' +
          '<path d="' + linePath + '" fill="none" stroke="' + spec.color + '" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" />' +
          '<line class="ts-crosshair hidden" x1="0" y1="' + padT + '" x2="0" y2="' + (padT + plotH) + '" stroke="rgba(241,245,249,0.4)" stroke-dasharray="3 3" />' +
          dotsSvg +
          xLabels +
        "</svg>" +
        '<div class="chart-tooltip hidden"></div>' +
      "</div>";

    const svgEl = card.querySelector("svg");
    const tip = card.querySelector(".chart-tooltip");
    const cross = card.querySelector(".ts-crosshair");
    svgEl.addEventListener("mousemove", function (ev) {
      const rect = svgEl.getBoundingClientRect();
      const relX = ((ev.clientX - rect.left) / Math.max(1, rect.width)) * w;
      let nearest = pts[0];
      let bestDist = Infinity;
      pts.forEach(function (p) {
        const d = Math.abs(p.x - relX);
        if (d < bestDist) {
          bestDist = d;
          nearest = p;
        }
      });
      if (!nearest) return;
      cross.classList.remove("hidden");
      cross.setAttribute("x1", nearest.x.toFixed(1));
      cross.setAttribute("x2", nearest.x.toFixed(1));
      tip.classList.remove("hidden");
      tip.textContent = fmtShortTime(nearest.ts) + " \u2022 " + nearest.v + " " + unit;
      const pctX = Math.min(72, Math.max(4, (nearest.x / w) * 100));
      tip.style.left = pctX + "%";
      tip.style.top = "4px";
    });
    svgEl.addEventListener("mouseleave", function () {
      cross.classList.add("hidden");
      tip.classList.add("hidden");
    });
    return card;
  }

  async function loadObservabilityMetrics() {
    try {
      const data = await fetchJson("/api/observability/metrics?range=" + encodeURIComponent(state.obsRange));
      const badge = $("obsSourceBadge");
      if (badge) {
        badge.textContent = data.prometheus_connected ? "Prometheus: Connected" : "Source: SQLite Historical";
        badge.className = "pill " + (data.prometheus_connected ? "ok-pill" : "state-pill");
      }
      const grid = $("obsMetricsGrid");
      if (!grid) return;
      grid.innerHTML = "";
      const series = data.series || {};
      const specs = [
        { key: "http_request_rate", title: "HTTP Request Rate", color: "var(--sky)" },
        { key: "control_plane_memory", title: "Control Plane Process Memory", color: "var(--indigo)" },
        { key: "audit_score", title: "DevSecOps Policy Score Trend", color: "var(--emerald)" },
        { key: "ml_latency", title: "MLOps Inference Latency Trend", color: "var(--violet)" },
      ];
      specs.forEach(function (sp) {
        grid.appendChild(buildTimeSeriesChartCard(sp, series[sp.key]));
      });
    } catch (err) {
      showToast("Metrics fetch error: " + err.message, "error");
    }
  }

  function startObsAutoRefresh() {
    stopObsAutoRefresh();
    if (!state.obsAutoRefresh || state.perspective !== "admin") return;
    state.obsTimerId = setInterval(function () {
      if (state.perspective === "admin" && state.user) {
        loadObservabilityMetrics();
        loadObservabilityLogs();
      }
    }, 10000);
  }

  function stopObsAutoRefresh() {
    if (state.obsTimerId) {
      clearInterval(state.obsTimerId);
      state.obsTimerId = null;
    }
  }

  /* ---------- Pure-SVG Visualization 3: Structured Log Explorer ---------- */
  async function loadObservabilityLogs() {
    try {
      const params = [
        "level=" + encodeURIComponent(state.logLevel),
        "component=" + encodeURIComponent(state.logComponent),
        "q=" + encodeURIComponent(state.logSearch),
        "limit=100",
      ].join("&");
      const data = await fetchJson("/api/observability/logs?" + params);
      const items = data.items || [];
      state.visibleLogs = items;
      if ($("logCountPill")) {
        $("logCountPill").textContent = items.length + " / " + (data.total_buffered || 0) + " buffered";
      }
      const term = $("logTerminal");
      if (!term) return;
      if (!items.length) {
        term.innerHTML = '<div class="muted" style="padding:12px;">No structured logs match the active filters.</div>';
        return;
      }
      term.innerHTML = items.map(function (it, idx) {
        const lvl = escapeHtml(it.level || "INFO");
        return '<div class="log-row" data-log-idx="' + idx + '">' +
          '<div class="log-row-main">' +
            '<span class="log-ts">' + escapeHtml(fmtTime(it.ts)) + "</span>" +
            '<span class="lvl-badge lvl-' + lvl + '">' + lvl + "</span>" +
            '<span class="log-comp">' + escapeHtml(it.component || "core") + "</span>" +
            '<span class="log-msg">' + escapeHtml(it.message || "") + "</span>" +
          "</div>" +
          '<pre class="log-json hidden">' + escapeHtml(JSON.stringify(it, null, 2)) + "</pre>" +
        "</div>";
      }).join("");

      term.querySelectorAll(".log-row").forEach(function (row) {
        row.addEventListener("click", function () {
          const jsonBox = row.querySelector(".log-json");
          if (jsonBox) jsonBox.classList.toggle("hidden");
        });
      });
    } catch (err) {
      showToast("Log explorer error: " + err.message, "error");
    }
  }

  /* ---------- Pure-SVG Visualization 4: DevSecOps 4-Axis Radar, Severity Donut & Trend ---------- */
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

  function renderDevSecOpsRadar(catScores) {
    const svg = $("auditRadarSvg");
    if (!svg) return;
    const cx = 120;
    const cy = 100;
    const maxR = 64;
    const axes = [
      { key: "security", label: "Security", dx: 0, dy: -1, lx: 0, ly: -12, anchor: "middle" },
      { key: "containers", label: "Containers", dx: 1, dy: 0, lx: 10, ly: 3, anchor: "start" },
      { key: "reliability", label: "Reliability", dx: 0, dy: 1, lx: 0, ly: 15, anchor: "middle" },
      { key: "cloud_iac", label: "Cloud IaC", dx: -1, dy: 0, lx: -10, ly: 3, anchor: "end" },
    ];

    let out = "";
    [0.25, 0.5, 0.75, 1.0].forEach(function (ratio) {
      const r = maxR * ratio;
      const pts = axes.map(function (a) {
        return (cx + a.dx * r).toFixed(1) + "," + (cy + a.dy * r).toFixed(1);
      }).join(" ");
      out += '<polygon points="' + pts + '" fill="none" stroke="rgba(148,163,184,0.18)" stroke-width="1" />';
    });

    axes.forEach(function (a) {
      out += '<line x1="' + cx + '" y1="' + cy + '" x2="' + (cx + a.dx * maxR) + '" y2="' + (cy + a.dy * maxR) +
        '" stroke="rgba(148,163,184,0.22)" stroke-width="1" />';
    });

    const dataPts = axes.map(function (a) {
      const val = Math.max(0, Math.min(100, Number(catScores[a.key] != null ? catScores[a.key] : 100)));
      const r = (val / 100) * maxR;
      return { x: cx + a.dx * r, y: cy + a.dy * r, val: val, a: a };
    });

    const polyStr = dataPts.map(function (p) { return p.x.toFixed(1) + "," + p.y.toFixed(1); }).join(" ");
    out += '<polygon points="' + polyStr + '" fill="rgba(56,189,248,0.22)" stroke="var(--sky)" stroke-width="2" />';

    dataPts.forEach(function (p) {
      out += '<circle cx="' + p.x.toFixed(1) + '" cy="' + p.y.toFixed(1) + '" r="3.6" fill="var(--sky)" stroke="var(--bg)" stroke-width="1.2" />';
      const tx = cx + p.a.dx * maxR + p.a.lx;
      const ty = cy + p.a.dy * maxR + p.a.ly;
      out += '<text x="' + tx + '" y="' + ty + '" text-anchor="' + p.a.anchor +
        '" fill="var(--text)" font-size="9.5" font-weight="700">' + p.a.label + " (" + p.val + ")</text>";
    });

    svg.innerHTML = out;
  }

  function renderSeverityDonut(summary) {
    const wrap = $("auditSeverityDonut");
    if (!wrap) return;
    const h = Number(summary.HIGH || 0);
    const m = Number(summary.MEDIUM || 0);
    const l = Number(summary.LOW || 0);
    const total = h + m + l;
    const r = 38;
    const circ = 2 * Math.PI * r;

    let segs = "";
    if (total === 0) {
      segs = '<circle cx="56" cy="56" r="' + r + '" fill="none" stroke="var(--emerald)" stroke-width="12" />';
    } else {
      const parts = [
        { val: h, color: "var(--rose)" },
        { val: m, color: "var(--amber)" },
        { val: l, color: "var(--sky)" },
      ];
      let offset = 0;
      parts.forEach(function (p) {
        if (!p.val) return;
        const len = (p.val / total) * circ;
        segs += '<circle cx="56" cy="56" r="' + r + '" fill="none" stroke="' + p.color +
          '" stroke-width="12" stroke-dasharray="' + len.toFixed(2) + " " + (circ - len).toFixed(2) +
          '" stroke-dashoffset="' + (-offset).toFixed(2) + '" />';
        offset += len;
      });
    }

    wrap.innerHTML =
      '<div class="donut-wrap">' +
        '<svg class="donut-svg" viewBox="0 0 112 112">' +
          '<g transform="rotate(-90 56 56)">' + segs + "</g>" +
          '<text x="56" y="54" text-anchor="middle" fill="var(--text)" font-size="16" font-weight="800">' + total + "</text>" +
          '<text x="56" y="68" text-anchor="middle" fill="var(--text-muted)" font-size="9">FINDINGS</text>' +
        "</svg>" +
        '<div style="display:flex;flex-direction:column;gap:5px;font-size:0.76rem;font-variant-numeric:tabular-nums;">' +
          '<div><i class="stacked-swatch" style="background:var(--rose);margin-right:6px;"></i>HIGH: <strong>' + h + "</strong></div>" +
          '<div><i class="stacked-swatch" style="background:var(--amber);margin-right:6px;"></i>MEDIUM: <strong>' + m + "</strong></div>" +
          '<div><i class="stacked-swatch" style="background:var(--sky);margin-right:6px;"></i>LOW: <strong>' + l + "</strong></div>" +
        "</div>" +
      "</div>";
  }

  function renderAuditTrendSparkline(items) {
    const svg = $("auditTrendSparkline");
    if (!svg) return;
    if (!items || !items.length) {
      svg.innerHTML = '<text x="105" y="30" text-anchor="middle" fill="var(--text-dim)" font-size="10">No persisted runs yet</text>';
      return;
    }
    const ordered = items.slice().reverse();
    const w = 210;
    const h = 52;
    const pad = 6;
    const pts = ordered.map(function (it, i) {
      const x = ordered.length === 1 ? w / 2 : pad + ((w - pad * 2) * i) / (ordered.length - 1);
      const sc = Math.max(0, Math.min(100, Number(it.score) || 0));
      const y = pad + (h - pad * 2) * (1 - sc / 100);
      return { x: x, y: y, sc: sc };
    });
    const d = pts.map(function (p, i) { return (i === 0 ? "M " : "L ") + p.x.toFixed(1) + " " + p.y.toFixed(1); }).join(" ");
    svg.innerHTML =
      '<path d="' + d + '" fill="none" stroke="var(--emerald)" stroke-width="2" stroke-linecap="round" />' +
      pts.map(function (p) {
        return '<circle cx="' + p.x.toFixed(1) + '" cy="' + p.y.toFixed(1) + '" r="2.6" fill="var(--emerald)"><title>Score: ' + p.sc + "</title></circle>";
      }).join("");
  }

  async function runAudit() {
    const btn = $("runAuditBtn");
    btn.disabled = true;
    $("auditSummary").textContent = "Scanning /workspace (read-only)...";
    try {
      const data = await fetchJson("/api/audit", { method: "POST" });
      renderAuditResult(data);
      showToast("Policy Scan #" + data.audit_id + " scored " + data.score + "/100");
      loadAuditHistory();
      loadEvents();
      loadObservabilityMetrics();
    } catch (err) {
      showToast("Policy scan failed: " + err.message, "error");
    } finally {
      applyRbacUi();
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
      "Policy Scan #" + (aid || "-") + " Score: " + score + "/100 (" + (data.scanned_files || 0) + " files scanned read-only).";
    $("downloadAuditMdBtn").disabled = !aid;

    const catScores = (data.category_scores && Object.keys(data.category_scores).length)
      ? data.category_scores
      : computeCategoryScoresFromFindings(data.findings);
    renderDevSecOpsRadar(catScores);
    renderSeverityDonut(summary);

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
      wrap.innerHTML = '<p class="muted" style="color:var(--emerald);">Zero findings detected! Workspace passed all DevSecOps policy checks.</p>';
      return;
    }
    if (!filtered.length) {
      wrap.innerHTML = '<p class="muted">No findings match the current severity or search filter.</p>';
      return;
    }

    wrap.innerHTML =
      "<table><thead><tr><th>Severity</th><th>Domain</th><th>Rule</th><th>File</th><th>Issue &amp; Remediation</th></tr></thead><tbody>" +
      filtered.map(function (f) {
        return "<tr>" +
          '<td><span class="sev-badge sev-' + escapeHtml(f.severity) + '">' + escapeHtml(f.severity) + "</span></td>" +
          "<td><code>" + escapeHtml(f.category || "security") + "</code></td>" +
          "<td><code>" + escapeHtml(f.rule) + "</code></td>" +
          "<td><code>" + escapeHtml(f.file) + ":" + escapeHtml(f.line) + "</code></td>" +
          "<td><div>" + escapeHtml(f.message) + '</div><div class="muted" style="font-size:0.76rem;">' + escapeHtml(f.remediation) + "</div></td>" +
          "</tr>";
      }).join("") +
      "</tbody></table>";
  }

  async function loadAuditHistory() {
    const data = await fetchJson("/api/history/audits?limit=20");
    const wrap = $("auditHistoryWrap");
    const items = data.items || [];
    state.auditHistory = items;
    renderAuditTrendSparkline(items);

    if (!items.length) {
      wrap.innerHTML = '<p class="muted">No persisted policy scans yet. Run a scan or click below.</p>';
      if (!state.currentAudit) {
        try {
          const roScan = await fetchJson("/api/audit");
          renderAuditResult(roScan);
        } catch (_e) {
          // Ignore if unauthenticated
        }
      }
      return;
    }
    wrap.innerHTML =
      "<table><thead><tr><th>ID</th><th>Timestamp</th><th>State</th><th>Score</th><th>Findings (H/M/L)</th><th>Files</th><th>Export</th></tr></thead><tbody>" +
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
      '<p style="margin-top:0;">' + escapeHtml(data.beginner_guide) + "</p>" +
      '<div class="muted" style="font-size:0.76rem;">' + escapeHtml(llmNote) + "</div>";

    const cmds = (data.engineer_commands || []).join("\n");
    $("panelEngineer").innerHTML =
      '<div class="row-actions" style="justify-content:flex-end;">' +
      '<button class="btn btn-sm" data-copy-val="' + escapeHtml(cmds) + '" type="button">Copy Commands</button></div>' +
      "<pre>" + escapeHtml(cmds) + "</pre>" +
      '<ul style="margin:10px 0 0;padding-left:18px;font-size:0.79rem;">' +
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

  /* ---------- IAM & RBAC Administration ---------- */
  function renderPermissionsMatrix() {
    const wrap = $("iamPermissionsMatrix");
    if (!wrap) return;
    const mark = function (ok) {
      return ok ? '<span class="pill ok-pill">Allow</span>' : '<span class="pill">Deny</span>';
    };
    wrap.innerHTML =
      "<table><thead><tr><th>Capability</th><th>cluster-admin</th><th>developer</th><th>viewer</th></tr></thead><tbody>" +
      RBAC_MATRIX.map(function (r) {
        return "<tr><td>" + escapeHtml(r.capability) + "</td><td>" + mark(r.admin) + "</td><td>" + mark(r.dev) + "</td><td>" + mark(r.viewer) + "</td></tr>";
      }).join("") +
      "</tbody></table>";
  }

  async function loadIamUsers() {
    const wrap = $("iamUsersWrap");
    if (!wrap) return;
    if (!isClusterAdmin()) {
      wrap.innerHTML = '<p class="muted">Directory listing is restricted to <code>cluster-admin</code>.</p>';
      return;
    }
    try {
      const data = await fetchJson("/api/auth/users");
      const items = data.items || [];
      if (!items.length) {
        wrap.innerHTML = '<p class="muted">No IAM accounts found.</p>';
        return;
      }
      wrap.innerHTML =
        "<table><thead><tr><th>User</th><th>Role</th><th>Created</th><th>Action</th></tr></thead><tbody>" +
        items.map(function (u) {
          const isSelf = state.user && u.username === state.user.username;
          return "<tr>" +
            "<td><strong>" + escapeHtml(u.username) + "</strong>" + (isSelf ? ' <span class="pill ok-pill">you</span>' : "") + "</td>" +
            '<td><span class="role-pill role-' + escapeHtml(u.role) + '">' + escapeHtml(u.role) + "</span></td>" +
            "<td>" + escapeHtml(fmtTime(u.created_at)) + "</td>" +
            '<td><button class="btn danger btn-sm" data-delete-user="' + escapeHtml(u.username) + '" type="button">Revoke</button></td>' +
            "</tr>";
        }).join("") +
        "</tbody></table>";

      wrap.querySelectorAll("[data-delete-user]").forEach(function (btn) {
        btn.addEventListener("click", function () {
          deleteIamUser(btn.getAttribute("data-delete-user"));
        });
      });
    } catch (err) {
      wrap.innerHTML = '<p class="muted">Unable to load IAM users: ' + escapeHtml(err.message) + "</p>";
    }
  }

  async function createIamUser() {
    if (!isClusterAdmin()) return;
    const username = ($("iamNewUser").value || "").trim();
    const password = $("iamNewPass").value || "";
    const role = $("iamNewRole").value || "viewer";
    if (!username || password.length < 4) {
      showToast("Provide a username and a password (min 4 characters).", "warn");
      return;
    }
    const btn = $("iamCreateUserBtn");
    btn.disabled = true;
    try {
      const created = await fetchJson("/api/auth/users", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: username, password: password, role: role }),
      });
      $("iamNewUser").value = "";
      $("iamNewPass").value = "";
      showToast("Provisioned IAM user " + created.username + " (" + created.role + ")");
      loadIamUsers();
      loadEvents();
    } catch (err) {
      showToast("IAM create error: " + err.message, "error");
    } finally {
      applyRbacUi();
    }
  }

  async function deleteIamUser(username) {
    if (!isClusterAdmin() || !username) return;
    try {
      await fetchJson("/api/auth/users/" + encodeURIComponent(username), { method: "DELETE" });
      showToast("Revoked IAM user " + username);
      loadIamUsers();
    } catch (err) {
      showToast("Revoke failed: " + err.message, "error");
    }
  }

  /* ---------- Platform Integrations ---------- */
  async function loadIntegrations() {
    try {
      const data = await fetchJson("/api/integrations");
      state.integrations = data;
      if ($("integrationsMetaBadge")) {
        $("integrationsMetaBadge").textContent = (data.links || []).length + " links \u2022 " + (data.env_vars || []).length + " env vars";
      }
      const svcs = data.services || [];
      $("integrationsServicesWrap").innerHTML = svcs.length
        ? "<table><thead><tr><th>Service</th><th>Profile / Tag</th><th>Internal</th><th>State</th></tr></thead><tbody>" +
          svcs.map(function (s) {
            const st = s.reachable
              ? '<span class="pill ok-pill">Reachable</span>'
              : (s.enabled ? '<span class="pill warn-pill">Enabled (Offline)</span>' : '<span class="pill">Idle</span>');
            return "<tr><td><strong>" + escapeHtml(s.display_name) + "</strong></td>" +
              "<td><code>" + escapeHtml(s.profile) + ":" + escapeHtml(s.version) + "</code></td>" +
              "<td><code>" + escapeHtml(s.internal_endpoint) + "</code></td>" +
              "<td>" + st + "</td></tr>";
          }).join("") + "</tbody></table>"
        : '<p class="muted">No services configured.</p>';

      const links = data.links || [];
      $("integrationsLinksWrap").innerHTML = links.length
        ? "<table><thead><tr><th>Source</th><th>Target</th><th>Protocol</th><th>Description</th></tr></thead><tbody>" +
          links.map(function (l) {
            return "<tr><td><code>" + escapeHtml(l.from) + "</code></td>" +
              "<td><code>" + escapeHtml(l.to) + "</code></td>" +
              '<td><span class="pill ok-pill">' + escapeHtml(l.protocol) + "</span></td>" +
              '<td class="muted">' + escapeHtml(l.description) + "</td></tr>";
          }).join("") + "</tbody></table>"
        : '<p class="muted">No active links.</p>';

      const envs = data.env_vars || [];
      $("integrationsEnvWrap").innerHTML = envs.length
        ? "<table><thead><tr><th>Variable</th><th>Masked Value</th><th>Status</th></tr></thead><tbody>" +
          envs.map(function (ev) {
            return "<tr><td><code>" + escapeHtml(ev.name) + "</code></td>" +
              "<td><code>" + escapeHtml(ev.value_masked) + "</code></td>" +
              '<td><span class="pill ' + (ev.configured ? "ok-pill" : "") + '">' + (ev.configured ? "Wired" : "Unset") + "</span></td></tr>";
          }).join("") + "</tbody></table>"
        : '<p class="muted">No wired environment variables found.</p>';
    } catch (err) {
      showToast("Integrations error: " + err.message, "error");
    }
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
        (ev.details ? '<div class="muted" style="font-size:0.75rem;">' + escapeHtml(ev.details) + "</div>" : "") +
        "</div>" +
        '<div class="muted tabular" style="font-size:0.73rem;font-family:var(--mono);">' + escapeHtml(fmtTime(ev.created_at)) + "</div>" +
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
        if (state.perspective === "admin") {
          loadEvents();
          loadObservabilityLogs();
        }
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

  /* ---------- AI & MLOps + Pure-SVG Visualization 6: Latency vs Quality Chart ---------- */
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

      '<div class="kpi-card"><div class="kpi-label">Optional BYOK Flags</div>' +
      '<div style="display:flex;flex-direction:column;gap:6px;margin-top:6px;">' +
      '<span class="pill ' + (gemOk ? "ok-pill" : "") + '">GEMINI_API_KEY: ' + (gemOk ? "Configured" : "Not Set") + "</span>" +
      '<span class="pill ' + (oaiOk ? "ok-pill" : "") + '">OPENAI_API_KEY: ' + (oaiOk ? "Configured" : "Not Set") + "</span>" +
      "</div></div>";

    const recs = ol.recommended_models || [];
    $("ollamaModelsGrid").innerHTML = recs.map(function (m) {
      return '<div class="svc-card">' +
        '<div><div class="svc-top"><strong>' + escapeHtml(m.model) + '</strong><span class="pill">' + escapeHtml(m.size_hint) + "</span></div>" +
        '<p class="muted" style="margin-top:6px;font-size:0.78rem;">' + escapeHtml(m.best_for) + "</p></div>" +
        '<div class="copy-cmd-row"><code>' + escapeHtml(m.pull_cmd) + "</code>" +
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
        '<div style="white-space:pre-wrap;font-size:0.87rem;margin-bottom:10px;">' + escapeHtml(data.answer) + "</div>" +
        (data.recommendations && data.recommendations.length
          ? '<div class="meta-label">Recommendations</div><ul style="margin:0 0 10px;padding-left:18px;font-size:0.81rem;">' +
            data.recommendations.map(function (r) { return "<li>" + escapeHtml(r) + "</li>"; }).join("") + "</ul>"
          : "") +
        (data.commands && data.commands.length
          ? '<div class="meta-label">Commands</div>' + data.commands.map(function (c) {
              return '<div class="copy-cmd-row" style="margin-top:4px;"><code>' + escapeHtml(c) + "</code>" +
                '<button class="btn btn-sm" data-copy-val="' + escapeHtml(c) + '" type="button">Copy</button></div>';
            }).join("")
          : "");
    } catch (err) {
      showToast("AI Assistant error: " + err.message, "error");
    } finally {
      applyRbacUi();
    }
  }

  function renderMlopsComparisonChart(runs) {
    const wrap = $("mlopsChartWrap");
    if (!wrap) return;
    if (!runs || !runs.length) {
      wrap.innerHTML = '<p class="muted">Run a benchmark to visualize quality score vs. latency across recorded runs.</p>';
      return;
    }

    const sample = runs.slice(0, 12).reverse();
    const w = 780;
    const h = 215;
    const splitX = 430;

    // Left: Dual-metric horizontal bars per run; Right: Scatter plot (Latency ms vs Quality Score)
    const maxLat = Math.max(25, sample.reduce(function (m, r) { return Math.max(m, Number(r.latency_ms) || 0); }, 0));

    let barsSvg = '<text x="10" y="16" fill="var(--text-muted)" font-size="10" font-family="var(--mono)">RECENT RUNS (QUALITY &amp; LATENCY)</text>';
    const rowH = Math.min(18, 165 / Math.max(1, sample.length));
    sample.forEach(function (r, idx) {
      const y = 26 + idx * rowH;
      const sc = Math.max(0, Math.min(100, Number(r.score) || 0));
      const lat = Number(r.latency_ms) || 0;
      const scW = (sc / 100) * 140;
      const latW = (lat / maxLat) * 110;
      barsSvg += '<text x="10" y="' + (y + 10) + '" fill="var(--text-muted)" font-size="9" font-family="var(--mono)">#' + r.id + "</text>";
      barsSvg += '<rect x="44" y="' + (y + 2) + '" width="140" height="8" rx="4" fill="rgba(148,163,184,0.12)" />';
      barsSvg += '<rect x="44" y="' + (y + 2) + '" width="' + scW.toFixed(1) + '" height="8" rx="4" fill="var(--emerald)" />';
      barsSvg += '<text x="190" y="' + (y + 10) + '" fill="var(--text)" font-size="8.8" font-family="var(--mono)">' + sc.toFixed(0) + "</text>";
      barsSvg += '<rect x="220" y="' + (y + 2) + '" width="110" height="8" rx="4" fill="rgba(148,163,184,0.12)" />';
      barsSvg += '<rect x="220" y="' + (y + 2) + '" width="' + latW.toFixed(1) + '" height="8" rx="4" fill="var(--violet)" />';
      barsSvg += '<text x="336" y="' + (y + 10) + '" fill="var(--text-muted)" font-size="8.8" font-family="var(--mono)">' + lat.toFixed(1) + "ms</text>";
    });

    // Scatter plot area on right
    const sx0 = splitX + 36;
    const sx1 = w - 20;
    const sy0 = 28;
    const sy1 = h - 30;
    const sw = sx1 - sx0;
    const sh = sy1 - sy0;

    let scatterSvg = '<text x="' + sx0 + '" y="16" fill="var(--text-muted)" font-size="10" font-family="var(--mono)">QUALITY SCORE (Y) VS LATENCY MS (X)</text>';
    scatterSvg += '<rect x="' + sx0 + '" y="' + sy0 + '" width="' + sw + '" height="' + sh + '" rx="6" fill="var(--code-bg)" stroke="var(--border)" />';
    [25, 50, 75, 100].forEach(function (val) {
      const gy = sy1 - (val / 100) * sh;
      scatterSvg += '<line x1="' + sx0 + '" y1="' + gy.toFixed(1) + '" x2="' + sx1 + '" y2="' + gy.toFixed(1) + '" stroke="rgba(148,163,184,0.12)" />';
      scatterSvg += '<text x="' + (sx0 - 5) + '" y="' + (gy + 3).toFixed(1) + '" text-anchor="end" fill="var(--text-dim)" font-size="8.5" font-family="var(--mono)">' + val + "</text>";
    });
    scatterSvg += '<text x="' + sx0 + '" y="' + (h - 10) + '" fill="var(--text-dim)" font-size="8.5" font-family="var(--mono)">0 ms</text>';
    scatterSvg += '<text x="' + sx1 + '" y="' + (h - 10) + '" text-anchor="end" fill="var(--text-dim)" font-size="8.5" font-family="var(--mono)">' + maxLat.toFixed(0) + " ms</text>";

    sample.forEach(function (r) {
      const sc = Math.max(0, Math.min(100, Number(r.score) || 0));
      const lat = Math.max(0, Number(r.latency_ms) || 0);
      const px = sx0 + (lat / maxLat) * (sw - 14) + 7;
      const py = sy1 - (sc / 100) * (sh - 12) - 6;
      const color = r.provider === "ollama" ? "var(--sky)" : (r.provider === "gemini" ? "var(--violet)" : "var(--emerald)");
      scatterSvg += '<circle class="ml-pt" data-run-label="' + escapeHtml("#" + r.id + " " + r.model_name + " (" + r.provider + ") \u2022 " + sc.toFixed(1) + " pts \u2022 " + lat.toFixed(1) + " ms") +
        '" cx="' + px.toFixed(1) + '" cy="' + py.toFixed(1) + '" r="5.5" fill="' + color + '" fill-opacity="0.85" stroke="var(--bg)" stroke-width="1.4" />';
    });

    wrap.innerHTML =
      '<svg class="mlops-svg" viewBox="0 0 ' + w + " " + h + '">' + barsSvg + scatterSvg + "</svg>" +
      '<div class="chart-tooltip hidden" id="mlopsTip"></div>';

    const tip = wrap.querySelector("#mlopsTip");
    wrap.querySelectorAll(".ml-pt").forEach(function (pt) {
      pt.addEventListener("mouseenter", function (ev) {
        if (!tip) return;
        tip.textContent = pt.getAttribute("data-run-label");
        tip.classList.remove("hidden");
        const rect = wrap.getBoundingClientRect();
        tip.style.left = Math.min(rect.width - 220, Math.max(8, ev.clientX - rect.left - 80)) + "px";
        tip.style.top = "6px";
      });
      pt.addEventListener("mouseleave", function () {
        if (tip) tip.classList.add("hidden");
      });
    });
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
    renderMlopsComparisonChart(runs);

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
          '<div class="muted" style="font-size:0.73rem;max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">' +
          escapeHtml(r.prompt_preview) + "</div></td>" +
          "<td><code>" + escapeHtml(r.model_name) + '</code> <span class="pill">' + escapeHtml(r.provider) + "</span></td>" +
          '<td><div class="inline-meter"><div class="bar-track"><div class="bar-fill ' + scCls + '" style="width:' + sc + '%"></div></div><strong>' + sc.toFixed(1) + "</strong></div></td>" +
          '<td><div class="inline-meter"><div class="bar-track"><div class="bar-fill" style="width:' + latPct + '%"></div></div><span>' + lat.toFixed(1) + "ms</span></div></td>" +
          '<td style="font-family:var(--mono);font-size:0.73rem;">' + escapeHtml(fmtTime(r.created_at)) + "</td>" +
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
      applyRbacUi();
    }
  }

  /* ---------- Ctrl+K Command Palette ---------- */
  const COMMANDS = [
    { label: "Developer: Overview & Topology", hint: "sec-overview", run: function () { switchPerspective("dev", "sec-overview"); } },
    { label: "Developer: Workloads & Scaffolder", hint: "sec-workloads", run: function () { switchPerspective("dev", "sec-workloads"); } },
    { label: "Developer: IaC & CI/CD Blueprints", hint: "sec-blueprints", run: function () { switchPerspective("dev", "sec-blueprints"); } },
    { label: "Developer: Service Catalog", hint: "sec-catalog", run: function () { switchPerspective("dev", "sec-catalog"); } },
    { label: "Developer: Cloud Emulation (AWS / Azure)", hint: "sec-cloud", run: function () { switchPerspective("dev", "sec-cloud"); } },
    { label: "Admin / Ops: Observability (Metrics & Logs)", hint: "sec-observability", run: function () { switchPerspective("admin", "sec-observability"); } },
    { label: "Admin / Ops: DevSecOps Policy Scan", hint: "sec-audit", run: function () { switchPerspective("admin", "sec-audit"); } },
    { label: "Admin / Ops: Incident RCA & Runbooks", hint: "sec-rca", run: function () { switchPerspective("admin", "sec-rca"); } },
    { label: "Admin / Ops: IAM & RBAC", hint: "sec-iam", run: function () { switchPerspective("admin", "sec-iam"); } },
    { label: "Admin / Ops: Platform Integrations", hint: "sec-integrations", run: function () { switchPerspective("admin", "sec-integrations"); } },
    { label: "AI & MLOps: Local LLM & AI Assistant", hint: "sec-ai-hub", run: function () { switchPerspective("ai", "sec-ai-hub"); } },
    { label: "AI & MLOps: MLOps Tracking & Benchmarks", hint: "sec-mlops", run: function () { switchPerspective("ai", "sec-mlops"); } },
    { label: "Action: Run DevSecOps Policy Scan", hint: "POST /api/audit", run: function () { if (canMutate()) { switchPerspective("admin", "sec-audit"); runAudit(); } else { showToast("Viewer role is read-only.", "warn"); } } },
    { label: "Action: Run Local MLOps Benchmark", hint: "POST /api/mlops/benchmark", run: function () { if (canMutate()) { switchPerspective("ai", "sec-mlops"); runBenchmark(); } else { showToast("Viewer role is read-only.", "warn"); } } },
    { label: "Action: Simulate CrashLoopBackOff RCA", hint: "POST /api/diagnose", run: function () { if (canMutate()) { switchPerspective("admin", "sec-rca"); runDiagnose("CrashLoopBackOff"); } else { showToast("Viewer role is read-only.", "warn"); } } },
    { label: "Copy CLI: ./pocketshift init", hint: "clipboard", run: function () { copyText("./pocketshift init", "Copied CLI command"); } },
    { label: "Copy CLI: ./pocketshift audit", hint: "clipboard", run: function () { copyText("./pocketshift audit", "Copied CLI command"); } },
    { label: "Copy CLI: ./pocketshift catalog list", hint: "clipboard", run: function () { copyText("./pocketshift catalog list", "Copied CLI command"); } },
    { label: "Copy CLI: ./pocketshift mlops-demo", hint: "clipboard", run: function () { copyText("./pocketshift mlops-demo", "Copied CLI command"); } },
    { label: "Copy CLI: ./pocketshift status", hint: "clipboard", run: function () { copyText("./pocketshift status", "Copied CLI command"); } },
  ];

  function openCmdPalette() {
    if (!state.user) return;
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

  /* ---------- Global Refresh & Event Binding ---------- */
  async function refreshAll() {
    await Promise.allSettled([
      loadOverview(),
      loadSystemInfo(),
      loadCatalog(),
      loadWorkspaceSummary(),
      loadTemplates(),
      loadCloudStatus(),
    ]);
    await loadTopology();
    if (state.perspective === "admin") {
      const jobs = [
        loadObservabilityMetrics(),
        loadObservabilityLogs(),
        loadEvents(),
        loadAuditHistory(),
        loadDiagnosisHistory(),
        loadIntegrations(),
      ];
      if (isClusterAdmin()) jobs.push(loadIamUsers());
      await Promise.allSettled(jobs);
    } else if (state.perspective === "ai") {
      await Promise.allSettled([loadAiStatus(), loadMlopsOverview()]);
    }
  }

  function bindEvents() {
    $("authSubmitBtn").addEventListener("click", submitAuthLogin);
    $("authPass").addEventListener("keydown", function (ev) {
      if (ev.key === "Enter") submitAuthLogin();
    });
    $("logoutBtn").addEventListener("click", submitAuthLogout);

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

    $("refreshAllBtn").addEventListener("click", function () {
      refreshAll().then(function () { showToast("Refreshed control plane state"); });
    });
    $("refreshWorkspaceBtn").addEventListener("click", loadWorkspaceSummary);

    $("dismissQuickstartBtn").addEventListener("click", function () {
      localStorage.setItem("pocketshift-quickstart-dismissed", "1");
      $("quickstartBanner").classList.add("hidden");
    });
    $("qsInspectBtn").addEventListener("click", function () {
      switchPerspective("dev", "sec-overview");
      loadWorkspaceSummary();
    });
    $("qsAuditBtn").addEventListener("click", function () {
      if (!canMutate()) return;
      switchPerspective("admin", "sec-audit");
      runAudit();
    });
    $("qsDemoBtn").addEventListener("click", function () {
      if (!canMutate()) return;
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

    // Observability range & logs
    $("obsRangeFilters").querySelectorAll(".filter-pill").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.obsRange = btn.getAttribute("data-obs-range") || "15m";
        $("obsRangeFilters").querySelectorAll(".filter-pill").forEach(function (b) { b.classList.remove("active"); });
        btn.classList.add("active");
        loadObservabilityMetrics();
      });
    });
    $("obsAutoRefreshToggle").addEventListener("click", function () {
      state.obsAutoRefresh = !state.obsAutoRefresh;
      const b = $("obsAutoRefreshToggle");
      b.textContent = "Auto-Refresh: " + (state.obsAutoRefresh ? "ON" : "OFF");
      b.setAttribute("aria-pressed", String(state.obsAutoRefresh));
      if (state.obsAutoRefresh) startObsAutoRefresh();
      else stopObsAutoRefresh();
    });

    $("logLevelFilters").querySelectorAll(".filter-pill").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.logLevel = btn.getAttribute("data-log-level") || "ALL";
        $("logLevelFilters").querySelectorAll(".filter-pill").forEach(function (b) { b.classList.remove("active"); });
        btn.classList.add("active");
        loadObservabilityLogs();
      });
    });
    $("logComponentInput").addEventListener("input", function (ev) {
      state.logComponent = ev.target.value || "";
      loadObservabilityLogs();
    });
    $("logSearchInput").addEventListener("input", function (ev) {
      state.logSearch = ev.target.value || "";
      loadObservabilityLogs();
    });
    $("refreshLogsBtn").addEventListener("click", loadObservabilityLogs);
    $("copyLogsBtn").addEventListener("click", function () {
      const txt = (state.visibleLogs || []).map(function (l) {
        return l.ts + " [" + l.level + "] " + l.component + ": " + l.message;
      }).join("\n");
      copyText(txt, "Copied logs");
    });

    // Policy Scan & History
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

    // RCA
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

    // Events, IAM, Integrations
    $("eventCategoryFilters").querySelectorAll(".filter-pill").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.eventCategoryFilter = btn.getAttribute("data-evt-cat") || "";
        $("eventCategoryFilters").querySelectorAll(".filter-pill").forEach(function (b) { b.classList.remove("active"); });
        btn.classList.add("active");
        loadEvents();
      });
    });
    $("refreshUsersBtn").addEventListener("click", loadIamUsers);
    $("iamCreateUserBtn").addEventListener("click", createIamUser);
    $("refreshIntegrationsBtn").addEventListener("click", loadIntegrations);

    // AI & MLOps
    $("refreshAiStatusBtn").addEventListener("click", loadAiStatus);
    document.querySelectorAll("[data-ai-prompt]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        if (!canMutate()) {
          showToast("Viewer role is read-only.", "warn");
          return;
        }
        $("aiQuestionInput").value = btn.getAttribute("data-ai-prompt");
        askAiAssistant();
      });
    });
    $("aiAskBtn").addEventListener("click", askAiAssistant);
    $("refreshMlopsBtn").addEventListener("click", loadMlopsOverview);
    $("runBenchmarkBtn").addEventListener("click", runBenchmark);

    // Command Palette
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

    document.addEventListener("click", function (ev) {
      const btn = ev.target && ev.target.closest ? ev.target.closest("[data-copy-val]") : null;
      if (btn) {
        copyText(btn.getAttribute("data-copy-val"), "Copied");
      }
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    initQuickstart();
    bindEvents();
    fetchJson("/api/auth/me").then(function (me) {
      showAuthenticatedShell(me);
      refreshAll();
      connectSse();
    }).catch(function () {
      showAuthGate("");
    });
  });
})();
