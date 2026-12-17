(() => {
  "use strict";

  const REFRESH_MS = 60_000;
  const elements = {
    rows: document.getElementById("device-rows"),
    search: document.getElementById("device-search"),
    toast: document.getElementById("toast")
  };
  let devices = [];
  let firewalls = [];
  let networkMapLoaded = false;
  let toastTimer;
  const nodeTypes = {
    router: ["Router", "↔"],
    switch: ["Switch", "⇄"],
    gateway: ["Gateway", "◇"],
    vpn: ["VPN", "⌁"],
    server: ["Server", "▣"],
    firewall: ["Firewall", "◈"],
    client: ["Client", "●"],
    nas: ["NAS", "▤"]
  };

  const escapeHtml = (value) => String(value ?? "").replace(/[&<>"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  })[char]);
  const clamp = (value) => Math.max(0, Math.min(100, Number(value) || 0));
  const percent = (value) => `${clamp(value).toFixed(0)}%`;
  const formatBytes = (bytes) => {
    if (!Number.isFinite(Number(bytes)) || Number(bytes) < 0) return "–";
    const units = ["B", "KB", "MB", "GB", "TB"];
    let value = Number(bytes);
    let unit = 0;
    while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit += 1; }
    return `${value.toFixed(value >= 100 || unit === 0 ? 0 : 1)} ${units[unit]}`;
  };
  const formatAge = (iso) => {
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return { label: "Unknown", detail: "" };
    const minutes = Math.max(0, Math.floor((Date.now() - date.getTime()) / 60_000));
    const label = minutes < 1 ? "just now" : minutes < 60 ? `${minutes} min ago` : `${Math.floor(minutes / 60)} hr ago`;
    return { label, detail: date.toLocaleString("en-US", { dateStyle: "short", timeStyle: "short" }) };
  };
  const deviceStatus = (device) => {
    const age = Date.now() - new Date(device.collected_at).getTime();
    if (!Number.isFinite(age) || age > 6 * 60 * 60 * 1000) return ["Offline", "status-offline"];
    if (age > 2 * 60 * 60 * 1000) return ["Stale", "status-stale"];
    return ["Online", "status-online"];
  };
  const progressClass = (value) => Number(value) >= 90 ? "high" : Number(value) >= 75 ? "medium" : "";

  function showToast(message, isError = false) {
    elements.toast.textContent = message;
    elements.toast.classList.toggle("error", isError);
    elements.toast.classList.add("visible");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => elements.toast.classList.remove("visible"), 4500);
  }

  function renderMetric(value, used, total) {
    const actual = clamp(value);
    const size = total > 0 ? `${formatBytes(used)} / ${formatBytes(total)}` : "";
    return `<div class="metric"><div class="metric-head"><span>${percent(actual)}</span></div><div class="progress ${progressClass(actual)}"><span style="width:${actual}%"></span></div>${size ? `<div class="memory-label">${escapeHtml(size)}</div>` : ""}</div>`;
  }

  function renderDevice(device) {
    const [status, statusClass] = deviceStatus(device);
    const age = formatAge(device.collected_at);
    const disks = Array.isArray(device.disks) ? device.disks : [];
    const disk = disks.reduce((largest, current) => Number(current.percent) > Number(largest?.percent ?? -1) ? current : largest, null);
    const diskCell = disk
      ? `<div class="metric"><div class="metric-head"><span>${percent(disk.percent)}</span><em>${escapeHtml(disk.mountpoint)}</em></div><div class="progress ${progressClass(disk.percent)}"><span style="width:${clamp(disk.percent)}%"></span></div><div class="disk-label">${escapeHtml(formatBytes(disk.used))} / ${escapeHtml(formatBytes(disk.total))}</div></div>`
      : '<span class="docker-none">No data</span>';
    const dockerCell = device.docker_available
      ? `<strong>${Number(device.containers_running) || 0}</strong> running${Number(device.containers_stopped) ? ` <span class="docker-none">· ${Number(device.containers_stopped)} stopped</span>` : ""}`
      : '<span class="docker-none">Unavailable</span>';
    const network = device.network_rate;
    const networkCell = network
      ? `<div class="network-value">↓ ${escapeHtml(formatBytes(network.rx_bytes_per_second))}/s</div><div class="network-sub">↑ ${escapeHtml(formatBytes(network.tx_bytes_per_second))}/s</div>`
      : '<span class="docker-none" title="At least two data points are required for throughput">Waiting for metrics</span>';
    const kind = /synology|ds|disk|nas/i.test(`${device.platform} ${device.hostname}`) ? "nas" : "";
    const icon = kind ? "▤" : "▣";
    return `<tr>
      <td><div class="device-name"><span class="device-icon ${kind}">${icon}</span><div><div class="device-title">${escapeHtml(device.hostname)}</div><div class="device-meta">${escapeHtml(device.platform || "Unknown platform")}</div></div></div></td>
      <td><span class="status-pill ${statusClass}"><i></i>${status}</span></td>
      <td>${renderMetric(device.cpu_percent)}</td>
      <td>${renderMetric(device.ram_percent, device.ram_used, device.ram_total)}</td>
      <td>${diskCell}</td><td>${networkCell}</td>
      <td class="docker-cell">${dockerCell}</td>
      <td><div class="time-cell">${age.label}</div><div class="time-detail">${escapeHtml(age.detail)}</div></td>
    </tr>`;
  }

  function render() {
    const query = elements.search.value.trim().toLocaleLowerCase("en");
    const filtered = devices.filter((device) =>
      `${device.hostname} ${device.platform}`.toLocaleLowerCase("en").includes(query));
    document.getElementById("device-total").textContent = `${filtered.length} ${filtered.length === 1 ? "device" : "devices"}`;
    if (!filtered.length) {
      elements.rows.innerHTML = `<tr><td colspan="8" class="empty-state">${devices.length ? "No matching devices found." : "No metrics available yet. Check the FTP upload and importer."}</td></tr>`;
      return;
    }
    elements.rows.innerHTML = filtered.map(renderDevice).join("");
  }

  function renderSummary(data) {
    devices = Array.isArray(data.devices) ? data.devices : [];
    const online = devices.filter((device) => deviceStatus(device)[0] === "Online").length;
    const active = devices.filter((device) => deviceStatus(device)[0] !== "Offline");
    const averageCpu = active.length
      ? active.reduce((sum, device) => sum + (Number(device.cpu_percent) || 0), 0) / active.length
      : 0;
    const running = devices.reduce((sum, device) => sum + (Number(device.containers_running) || 0), 0);
    const stopped = devices.reduce((sum, device) => sum + (Number(device.containers_stopped) || 0), 0);
    document.getElementById("total-devices").textContent = devices.length;
    document.getElementById("online-devices").textContent = `${online} / ${devices.length}`;
    document.getElementById("online-caption").textContent = devices.length - online
      ? `${devices.length - online} ${devices.length - online === 1 ? "device" : "devices"} with stale data`
      : "Currently reachable";
    document.getElementById("average-cpu").textContent = averageCpu.toFixed(1);
    document.getElementById("container-count").textContent = running;
    document.getElementById("container-caption").textContent = "Running";
    document.getElementById("stopped-caption").textContent = stopped ? `· ${stopped} stopped` : "";
    document.getElementById("nav-device-count").textContent = devices.length;
    render();
  }

  function renderFirewall(data) {
    firewalls = Array.isArray(data.firewalls) ? data.firewalls : [];
    document.getElementById("nav-firewall-count").textContent = firewalls.length;
    const decisions = firewalls.reduce((sum, firewall) => sum + (Number(firewall.active_decisions) || 0), 0);
    const alerts = firewalls.reduce((sum, firewall) => sum + (Number(firewall.alerts_total) || 0), 0);
    const bouncers = firewalls.reduce((sum, firewall) => sum + (Number(firewall.bouncers_total) || 0), 0);
    document.getElementById("firewall-decisions").textContent = decisions;
    document.getElementById("firewall-alerts").textContent = alerts;
    document.getElementById("firewall-bouncers").textContent = bouncers;
    document.getElementById("firewall-host-total").textContent = `${firewalls.length} ${firewalls.length === 1 ? "Host" : "Hosts"}`;
    const rows = document.getElementById("firewall-rows");
    const decisionRows = document.getElementById("decision-rows");
    if (!firewalls.length) {
      rows.innerHTML = '<tr><td colspan="6" class="empty-state">No CrowdSec data available yet. Check the CrowdSec collector and importer.</td></tr>';
      decisionRows.innerHTML = '<tr><td colspan="4" class="empty-state">No active decisions available.</td></tr>';
      return;
    }
    rows.innerHTML = firewalls.map((firewall) => {
      const [status, statusClass] = deviceStatus(firewall);
      const age = formatAge(firewall.collected_at);
      return `<tr>
        <td><div class="device-name"><span class="device-icon firewall-icon">◈</span><div><div class="device-title">${escapeHtml(firewall.hostname)}</div><div class="device-meta">${escapeHtml(firewall.platform || "CrowdSec")}</div></div></div></td>
        <td><span class="status-pill ${statusClass}"><i></i>${status}</span></td>
        <td><strong class="firewall-count">${Number(firewall.active_decisions) || 0}</strong></td>
        <td>${Number(firewall.alerts_total) || 0}</td><td>${Number(firewall.bouncers_total) || 0}</td>
        <td><div class="time-cell">${age.label}</div><div class="time-detail">${escapeHtml(age.detail)}</div></td>
      </tr>`;
    }).join("");
    const currentDecisions = firewalls.flatMap((firewall) =>
      (Array.isArray(firewall.decisions) ? firewall.decisions : []).map((decision) => ({ ...decision, hostname: firewall.hostname })));
    decisionRows.innerHTML = currentDecisions.length
      ? currentDecisions.map((decision) => `<tr>
          <td>${escapeHtml(decision.hostname)}</td><td>${escapeHtml(decision.scenario)}</td>
          <td>${escapeHtml(decision.scope || "–")}</td><td>${escapeHtml(decision.duration || "–")}</td>
        </tr>`).join("")
      : '<tr><td colspan="4" class="empty-state">No active decisions.</td></tr>';
  }

  async function refreshFirewall(showMessage = false) {
    try {
      const response = await fetch("/api.php?endpoint=firewall", { headers: { Accept: "application/json" }, cache: "no-store" });
      let data;
      try {
        data = await response.json();
      } catch {
        data = {};
      }
      if (!response.ok) throw new Error(data.error || `API antwortet mit HTTP ${response.status}`);
      renderFirewall(data);
    } catch (error) {
      if (!firewalls.length) {
        const detail = escapeHtml(error.message || "Unknown error");
        const message = responseErrorMessage(error);
        document.getElementById("firewall-rows").innerHTML = `<tr><td colspan="6" class="empty-state">${message}<br><span class="firewall-error-detail">${detail}</span></td></tr>`;
        document.getElementById("decision-rows").innerHTML = `<tr><td colspan="4" class="empty-state">${message}<br><span class="firewall-error-detail">${detail}</span></td></tr>`;
      }
      if (showMessage) showToast(`Could not load firewall data: ${error.message}`, true);
    }
  }

  function renderNetworkMap(data) {
    const nodes = Array.isArray(data.nodes) ? data.nodes : [];
    const links = Array.isArray(data.links) ? data.links : [];
    const nodeById = new Map(nodes.map((node) => [node.id, node]));
    document.getElementById("map-node-count").textContent = `${nodes.length} ${nodes.length === 1 ? "device" : "devices"}`;
    document.getElementById("map-link-count").textContent = `${links.length} ${links.length === 1 ? "connection" : "connections"}`;
    if (!nodes.length) {
      document.getElementById("network-map-content").innerHTML =
        '<p class="empty-state">No network nodes have been added. Add devices and connections in <code>server/network_map.json</code>.</p>';
      return;
    }

    const validNodes = nodes.filter((node) =>
      /^[A-Za-z0-9._-]{1,64}$/.test(node.id)
      && typeof node.label === "string"
      && Object.prototype.hasOwnProperty.call(nodeTypes, node.type)
      && Number.isFinite(Number(node.x))
      && Number.isFinite(Number(node.y))
      && Number(node.x) >= 100 && Number(node.x) <= 900
      && Number(node.y) >= 50 && Number(node.y) <= 550);
    if (validNodes.length !== nodes.length) {
      throw new Error("The network topology contains invalid nodes.");
    }

    const validLinks = links.filter((link) =>
      nodeById.has(link.from) && nodeById.has(link.to) && link.from !== link.to);
    if (validLinks.length !== links.length) {
      throw new Error("The network topology contains invalid links.");
    }
    const lines = validLinks.map((link) => {
      const from = nodeById.get(link.from);
      const to = nodeById.get(link.to);
      const x1 = Number(from.x);
      const y1 = Number(from.y);
      const x2 = Number(to.x);
      const y2 = Number(to.y);
      const label = typeof link.label === "string" && link.label
        ? `<text class="map-link-label" x="${(x1 + x2) / 2}" y="${(y1 + y2) / 2 - 7}">${escapeHtml(link.label)}</text>`
        : "";
      return `<g class="map-link"><line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}"></line>${label}</g>`;
    }).join("");
    const shapes = validNodes.map((node) => {
      const [typeLabel, icon] = nodeTypes[node.type];
      const x = Number(node.x);
      const y = Number(node.y);
      return `<g class="map-node ${node.type}" role="img" aria-label="${escapeHtml(`${node.label}, ${typeLabel}`)}">
        <rect x="${x - 90}" y="${y - 34}" width="180" height="68" rx="12"></rect>
        <text class="map-node-icon" x="${x - 68}" y="${y + 6}">${icon}</text>
        <text class="map-node-label" x="${x - 48}" y="${y - 2}">${escapeHtml(node.label)}</text>
        <text class="map-node-type" x="${x - 48}" y="${y + 17}">${typeLabel}</text>
      </g>`;
    }).join("");
    document.getElementById("network-map-content").innerHTML =
      `<svg class="network-map-svg" viewBox="0 0 1000 600" role="img" aria-label="Network map with ${validNodes.length} nodes and ${validLinks.length} links">${lines}${shapes}</svg>`;
  }

  async function refreshNetworkMap() {
    try {
      const response = await fetch("/api.php?endpoint=network-map", { headers: { Accept: "application/json" }, cache: "no-store" });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || `API antwortet mit HTTP ${response.status}`);
      renderNetworkMap(data);
      networkMapLoaded = true;
    } catch (error) {
      const content = document.getElementById("network-map-content");
      content.innerHTML = `<p class="empty-state">Could not load network topology: ${escapeHtml(error.message)}</p>`;
    }
  }

  function responseErrorMessage(error) {
    if (/Endpoint not found|Endpunkt nicht gefunden|HTTP 404/.test(error.message)) {
      return "Firewall API not found. Update server/api.php on the web server.";
    }
    if (/HTTP 500|SQLite-Datenbankfehler|SQLite-Datenbank ist nicht beschreibbar|PDO_SQLITE/.test(error.message)) {
      return "The firewall API reported a server error. Check server/db.php, MONITOR_DB, and the PHP error log.";
    }
    return "Could not load firewall data.";
  }

  async function refresh(showMessage = false) {
    const buttons = [document.getElementById("refresh-button"), document.getElementById("refresh-button-secondary")];
    buttons.forEach((button) => { button.disabled = true; });
    try {
      const response = await fetch("/api.php?endpoint=overview", { headers: { Accept: "application/json" }, cache: "no-store" });
      let data;
      try {
        data = await response.json();
      } catch {
        data = {};
      }
      if (!response.ok) throw new Error(data.error || `API antwortet mit HTTP ${response.status}`);
      renderSummary(data);
      document.getElementById("updated-at").textContent = `Updated ${new Date().toLocaleTimeString("en-US", { hour: "2-digit", minute: "2-digit" })}`;
      if (showMessage) showToast("Monitoring data updated.");
    } catch (error) {
      if (!devices.length) elements.rows.innerHTML = '<tr><td colspan="8" class="empty-state">Monitoring API unavailable. Check the nginx proxy and Python server.</td></tr>';
      showToast(`Could not load data: ${error.message}`, true);
    } finally {
      buttons.forEach((button) => { button.disabled = false; });
    }
    await refreshFirewall(showMessage);
  }

  function activatePage(page, href, scroll = true) {
    document.getElementById("overview-page").hidden = page !== "overview";
    document.getElementById("firewall-page").hidden = page !== "firewall";
    document.getElementById("network-map-page").hidden = page !== "network-map";
    const activeHref = href === "#devices" ? "#devices"
      : page === "firewall" ? "#firewall"
        : page === "network-map" ? "#network-map" : "#overview";
    const activeLink = document.querySelector(`.nav-link[data-page="${page}"][href="${activeHref}"]`);
    document.querySelectorAll(".nav-link[data-page]").forEach((item) => {
      item.classList.toggle("active", item === activeLink);
    });
    if (page === "network-map" && !networkMapLoaded) refreshNetworkMap();
    if (!scroll) return;
    if (page === "overview" && activeHref === "#devices") {
      document.getElementById("devices").scrollIntoView({ behavior: "smooth" });
    } else {
      window.scrollTo({ top: 0, behavior: "smooth" });
    }
  }

  function navigate(event) {
    const link = event.target.closest("[data-page]");
    if (!link) return;
    event.preventDefault();
    const href = link.getAttribute("href");
    activatePage(link.dataset.page, href);
    window.history.pushState(null, "", href);
    closeMobileNav();
  }

  const sidebar = document.getElementById("sidebar");
  const menuButton = document.getElementById("menu-button");
  const backdrop = document.getElementById("mobile-nav-backdrop");
  function closeMobileNav() {
    sidebar.classList.remove("mobile-open");
    backdrop.hidden = true;
    menuButton.setAttribute("aria-expanded", "false");
    menuButton.setAttribute("aria-label", "Open menu");
  }
  menuButton.addEventListener("click", () => {
    const isOpen = sidebar.classList.toggle("mobile-open");
    backdrop.hidden = !isOpen;
    menuButton.setAttribute("aria-expanded", String(isOpen));
    menuButton.setAttribute("aria-label", isOpen ? "Close menu" : "Open menu");
  });
  backdrop.addEventListener("click", closeMobileNav);
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeMobileNav();
  });
  sidebar.addEventListener("click", navigate);
  window.addEventListener("popstate", () => {
    const href = window.location.hash;
    const page = href === "#firewall" ? "firewall" : href === "#network-map" ? "network-map" : "overview";
    activatePage(page, href, false);
    closeMobileNav();
  });
  const initialHash = window.location.hash;
  activatePage(initialHash === "#firewall" ? "firewall" : initialHash === "#network-map" ? "network-map" : "overview", initialHash, false);
  elements.search.addEventListener("input", render);
  document.getElementById("refresh-button").addEventListener("click", () => refresh(true));
  document.getElementById("refresh-button-secondary").addEventListener("click", () => refresh(true));
  setInterval(() => {
    refresh();
    if (devices.length) render();
  }, REFRESH_MS);
  refresh();
})();