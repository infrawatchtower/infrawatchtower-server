(() => {
  "use strict";

  const REFRESH_MS = 60_000;
  const elements = {
    rows: document.getElementById("device-rows"),
    search: document.getElementById("device-search"),
    toast: document.getElementById("toast")
  };
  let devices = [];
  let selectedDeviceId = "";
  let deviceDetailRequest = 0;
  const expandedDiskDevices = new Set();
  const expandedIpDevices = new Set();
  let firewalls = [];
  let softwareDevices = [];
  let softwarePackages = [];
  let softwarePage = 1;
  let softwareSort = { key: "device", direction: "asc" };
  let softwareUpdates = 0;
  let softwareDataLoaded = false;
  let firewallDataLoaded = false;
  let networkMapLoaded = false;
  let networkMap = { nodes: [], links: [] };
  let mapDirty = false;
  let mapConnectMode = false;
  let mapConnectStart = null;
  let selectedMapNode = null;
  let selectedMapLink = null;
  let mapEditNodeId = null;
  let mapDrag = null;
  let mapJustDragged = false;
  let mapSaving = false;
  let dashboardStarted = false;
  let dashboardInitialized = false;
  let countryPolicyEnabled = true;
  let countryPolicyMode = "allowlist";
  let countrySelection = new Set(["DE", "CH"]);
  let countryCodes = [];
  let toastTimer;
  const nodeTypes = {
    router: ["Router", "↔"],
    switch: ["Switch", "⇄"],
    gateway: ["Gateway", "◇"],
    vpn: ["VPN", "⌁"],
    server: ["Server", "▣"],
    firewall: ["Firewall", "◈"],
    client: ["Client", "●"],
    nas: ["NAS", "▤"],
    access_point: ["Access point", "⌁"],
    modem: ["Modem", "◉"],
    load_balancer: ["Load balancer", "⇄"],
    printer: ["Printer", "▤"],
    iot: ["IoT device", "◉"],
    cloud: ["Cloud/service", "☁"],
    web_server: ["Web server", "▣"],
    ftp_server: ["FTP server", "↔"],
    reverse_proxy: ["Reverse proxy", "⇄"]
  };
  const countryNames = new Intl.DisplayNames(["en"], { type: "region" });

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

  function closeNotifications() {
    document.getElementById("notification-panel").hidden = true;
    document.getElementById("notification-button").setAttribute("aria-expanded", "false");
  }

  function updateNotifications() {
    const activeAlerts = devices.flatMap((device) =>
      (Array.isArray(device.threshold_alerts) ? device.threshold_alerts : [])
        .filter((alert) => alert.active)
        .map((alert) => ({ device, alert })));
    const count = document.getElementById("notification-count");
    const button = document.getElementById("notification-button");
    count.textContent = activeAlerts.length > 99 ? "99+" : String(activeAlerts.length);
    count.hidden = activeAlerts.length === 0;
    button.setAttribute("aria-label", `Notifications, ${activeAlerts.length} active alert${activeAlerts.length === 1 ? "" : "s"}`);
    document.getElementById("notification-summary").textContent =
      `${activeAlerts.length} active ${activeAlerts.length === 1 ? "alert" : "alerts"}`;
    document.getElementById("notification-list").innerHTML = activeAlerts.length
      ? activeAlerts.map(({ device, alert }) => {
        const label = alert.metric_key === "cpu_percent"
          ? "CPU"
          : alert.metric_key === "ram_percent"
            ? "Memory"
            : `Disk ${alert.metric_key.slice(5)}`;
        return `<button class="notification-item" type="button" role="listitem" data-host-id="${escapeHtml(device.host_id)}">
          <span class="notification-item-top"><strong>${escapeHtml(device.hostname)}</strong><span>Open device →</span></span>
          <span class="notification-item-metric">${escapeHtml(label)}</span>
          <span class="notification-item-value">${Number(alert.value).toFixed(1)}% <i>· limit ${Number(alert.threshold).toFixed(1)}%</i></span>
        </button>`;
      }).join("")
      : '<p class="notification-empty">No active metric alerts.</p>';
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
    const diskKey = String(device.hostname ?? "");
    const disksExpanded = expandedDiskDevices.has(diskKey);
    const additionalDiskCount = Math.max(0, disks.length - 1);
    const diskCell = disks.length
      ? `<div class="disk-metrics" data-device-name="${escapeHtml(diskKey)}">${disks.map((disk, index) => {
        const hidden = index > 0 && !disksExpanded ? " hidden" : "";
        const toggle = index === 0 && disks.length > 1
          ? `<button class="disk-toggle" type="button" aria-label="${disksExpanded ? "Hide" : "Show"} ${additionalDiskCount} additional disk${additionalDiskCount === 1 ? "" : "s"}" aria-expanded="${disksExpanded}"><svg viewBox="0 0 16 16" aria-hidden="true"><path d="m4 6 4 4 4-4"></path></svg></button>`
          : "";
        return `<div class="metric disk-metric"${hidden}><div class="disk-metric-top"><div class="metric-head"><span>${percent(disk.percent)}</span><em>${escapeHtml(disk.mountpoint)}</em></div>${toggle}</div><div class="progress ${progressClass(disk.percent)}"><span style="width:${clamp(disk.percent)}%"></span></div><div class="disk-label">${escapeHtml(formatBytes(disk.used))} / ${escapeHtml(formatBytes(disk.total))}</div></div>`;
      }).join("")}</div>`
      : '<span class="docker-none">No data</span>';
    const dockerCell = device.docker_available
      ? `<strong>${Number(device.containers_running) || 0}</strong> running${Number(device.containers_stopped) ? ` <span class="docker-none">· ${Number(device.containers_stopped)} stopped</span>` : ""}`
      : '<span class="docker-none">Unavailable</span>';
    const network = device.network_rate;
    const networkCell = network
      ? `<div class="network-value">↓ ${escapeHtml(formatBytes(network.rx_bytes_per_second))}/s</div><div class="network-sub">↑ ${escapeHtml(formatBytes(network.tx_bytes_per_second))}/s</div>`
      : '<span class="docker-none" title="At least two data points are required for throughput">Waiting for metrics</span>';
    const ipAddresses = Array.isArray(device.ip_addresses)
      ? device.ip_addresses.filter((address) => typeof address === "string")
      : [];
    const ipKey = String(device.host_id ?? device.hostname ?? "");
    const ipsExpanded = expandedIpDevices.has(ipKey);
    const additionalIpCount = Math.max(0, ipAddresses.length - 1);
    const ipCell = ipAddresses.length
      ? `<div class="device-ip-list" data-device-id="${escapeHtml(ipKey)}">${ipAddresses.map((address, index) => {
        const isLast = index === ipAddresses.length - 1;
        const hidden = !isLast && !ipsExpanded ? " hidden" : "";
        const toggle = isLast && ipAddresses.length > 1
          ? `<button class="ip-toggle" type="button" aria-label="${ipsExpanded ? "Hide" : "Show"} ${additionalIpCount} additional IP address${additionalIpCount === 1 ? "" : "es"}" aria-expanded="${ipsExpanded}"><svg viewBox="0 0 16 16" aria-hidden="true"><path d="m4 6 4 4 4-4"></path></svg></button>`
          : "";
        return `<div class="device-ip-entry"${hidden}><span class="device-ip" title="${escapeHtml(address)}">${escapeHtml(address)}</span>${toggle}</div>`;
      }).join("")}</div>`
      : '<span class="docker-none">Not reported</span>';
    const kind = /synology|ds|disk|nas/i.test(`${device.platform} ${device.hostname}`) ? "nas" : "";
    const icon = kind ? "▤" : "▣";
    const activeAlerts = (Array.isArray(device.threshold_alerts) ? device.threshold_alerts : [])
      .filter((alert) => alert.active).length;
    return `<tr>
      <td><div class="device-name"><span class="device-icon ${kind}">${icon}</span><div><a class="device-title device-link" href="#device/${encodeURIComponent(device.host_id)}">${escapeHtml(device.hostname)}</a><div class="device-meta">${escapeHtml(device.platform || "Unknown platform")}${activeAlerts ? ` · <span class="metric-alert-inline">${activeAlerts} alert${activeAlerts === 1 ? "" : "s"}</span>` : ""}</div></div></div></td>
      <td>${ipCell}</td>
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
      `${device.hostname} ${device.platform} ${(Array.isArray(device.ip_addresses) ? device.ip_addresses : []).join(" ")}`.toLocaleLowerCase("en").includes(query));
    document.getElementById("device-total").textContent = `${filtered.length} ${filtered.length === 1 ? "device" : "devices"}`;
    if (!filtered.length) {
      elements.rows.innerHTML = `<tr><td colspan="9" class="empty-state">${devices.length ? "No matching devices found." : "No metrics available yet. Check the collector upload and server logs."}</td></tr>`;
      return;
    }
    elements.rows.innerHTML = filtered.map(renderDevice).join("");
  }

  function downsampleSeries(series, maxPoints = 240) {
    if (series.length <= maxPoints) return series;
    return Array.from({ length: maxPoints }, (_, index) =>
      series[Math.round(index * (series.length - 1) / (maxPoints - 1))]);
  }

  function networkRateSeries(samples) {
    const rates = [];
    for (let index = 1; index < samples.length; index += 1) {
      const previous = samples[index - 1];
      const current = samples[index];
      const elapsed = (new Date(current.collected_at).getTime() - new Date(previous.collected_at).getTime()) / 1000;
      const received = Number(current.net_bytes_recv) - Number(previous.net_bytes_recv);
      const sent = Number(current.net_bytes_sent) - Number(previous.net_bytes_sent);
      if (elapsed > 0 && received >= 0 && sent >= 0) {
        rates.push({ sample: current, rx: received / elapsed, tx: sent / elapsed });
      }
    }
    return rates;
  }

  function renderSparkline(values, label, color, fixedMaximum = null) {
    if (values.length < 2) return '<span class="sparkline-empty">–</span>';
    const series = downsampleSeries(values);
    const min = fixedMaximum === null ? Math.min(...series) : 0;
    const max = fixedMaximum ?? Math.max(...series);
    const range = max - min || 1;
    const points = series.map((value, index) => {
      const x = 2 + index * 116 / (series.length - 1);
      const y = 23 - (value - min) * 18 / range;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    }).join(" ");
    return `<svg class="metric-sparkline" viewBox="0 0 120 26" role="img" aria-label="${escapeHtml(label)} trend">
      <polyline points="${points}" fill="none" stroke="${color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"></polyline>
    </svg>`;
  }

  function renderHistoryChart(samples, metricKey, label, color) {
    const series = samples.map((sample) => {
      if (metricKey.startsWith("disk:")) {
        const mountpoint = metricKey.slice(5);
        const disk = (Array.isArray(sample.disks) ? sample.disks : []).find((item) => item.mountpoint === mountpoint);
        return disk ? { sample, value: Number(disk.percent) } : null;
      }
      const value = Number(sample[metricKey]);
      return Number.isFinite(value) ? { sample, value } : null;
    }).filter((point) => point && Number.isFinite(point.value));
    const pointsToPlot = downsampleSeries(series);
    if (!pointsToPlot.length) return "";
    const width = 720;
    const height = 150;
    const left = 34;
    const right = 10;
    const top = 12;
    const bottom = 25;
    const plotWidth = width - left - right;
    const plotHeight = height - top - bottom;
    const points = pointsToPlot.map(({ value }, index) => {
      const x = left + (pointsToPlot.length === 1 ? plotWidth / 2 : index * plotWidth / (pointsToPlot.length - 1));
      const y = top + (100 - clamp(value)) * plotHeight / 100;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    }).join(" ");
    const lastValue = series[series.length - 1].value;
    const firstAt = new Date(series[0].sample.collected_at);
    const lastAt = new Date(series[series.length - 1].sample.collected_at);
    const labelTime = (date) => Number.isNaN(date.getTime()) ? "–" : date.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
    const guides = [0, 50, 100].map((value) => {
      const y = top + (100 - value) * plotHeight / 100;
      return `<line class="history-grid-line" x1="${left}" y1="${y}" x2="${width - right}" y2="${y}"></line><text class="history-axis-label" x="${left - 7}" y="${y + 3}">${value}%</text>`;
    }).join("");
    return `<article class="history-chart">
      <div class="history-chart-heading"><strong title="${escapeHtml(label)}">${escapeHtml(label)}</strong><span>${lastValue.toFixed(1)}% latest</span></div>
      <svg viewBox="0 0 ${width} ${height}" role="img" aria-label="${escapeHtml(label)} usage history, latest ${lastValue.toFixed(1)} percent">
        ${guides}<polyline points="${points}" fill="none" stroke="${color}" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"></polyline>
        <text class="history-axis-label" x="${left}" y="${height - 5}">${escapeHtml(labelTime(firstAt))}</text>
        <text class="history-axis-label" x="${width - right}" y="${height - 5}" text-anchor="end">${escapeHtml(labelTime(lastAt))}</text>
      </svg>
    </article>`;
  }

  function renderNetworkHistoryChart(rates, metricKey, label, color) {
    const series = rates.filter((sample) => Number.isFinite(sample[metricKey]));
    if (!series.length) {
      return `<article class="history-chart"><div class="history-chart-heading"><strong>${escapeHtml(label)}</strong><span>Waiting for two samples</span></div><p class="network-history-empty">No throughput history is available for this period.</p></article>`;
    }
    const plotPoints = downsampleSeries(series);
    const values = series.map((sample) => sample[metricKey]);
    const maxValue = Math.max(...values, 1);
    const width = 720;
    const height = 150;
    const left = 62;
    const right = 10;
    const top = 12;
    const bottom = 25;
    const plotWidth = width - left - right;
    const plotHeight = height - top - bottom;
    const points = plotPoints.map((sample, index) => {
      const x = left + (plotPoints.length === 1 ? plotWidth / 2 : index * plotWidth / (plotPoints.length - 1));
      const y = top + (maxValue - sample[metricKey]) * plotHeight / maxValue;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    }).join(" ");
    const firstAt = new Date(series[0].sample.collected_at);
    const last = series[series.length - 1];
    const lastAt = new Date(last.sample.collected_at);
    const labelTime = (date) => Number.isNaN(date.getTime()) ? "–" : date.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
    const guides = [0, 0.5, 1].map((fraction) => {
      const y = top + (1 - fraction) * plotHeight;
      return `<line class="history-grid-line" x1="${left}" y1="${y}" x2="${width - right}" y2="${y}"></line><text class="history-axis-label" x="${left - 7}" y="${y + 3}" text-anchor="end">${escapeHtml(formatBytes(maxValue * fraction))}/s</text>`;
    }).join("");
    return `<article class="history-chart">
      <div class="history-chart-heading"><strong>${escapeHtml(label)}</strong><span>${escapeHtml(formatBytes(last[metricKey]))}/s latest</span></div>
      <svg viewBox="0 0 ${width} ${height}" role="img" aria-label="${escapeHtml(label)} network throughput history">
        ${guides}<polyline points="${points}" fill="none" stroke="${color}" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"></polyline>
        <text class="history-axis-label" x="${left}" y="${height - 5}">${escapeHtml(labelTime(firstAt))}</text>
        <text class="history-axis-label" x="${width - right}" y="${height - 5}" text-anchor="end">${escapeHtml(labelTime(lastAt))}</text>
      </svg>
    </article>`;
  }

  function renderDeviceDetail(device, samples, alertData) {
    const thresholdAlerts = Array.isArray(alertData.alerts) ? alertData.alerts : [];
    const alertByKey = new Map(thresholdAlerts.map((alert) => [alert.metric_key, alert]));
    const [status, statusClass] = deviceStatus(device);
    const disks = Array.isArray(device.disks) ? device.disks : [];
    const addresses = Array.isArray(device.ip_addresses) ? device.ip_addresses : [];
    const networkRates = networkRateSeries(samples);
    const latestRate = networkRates[networkRates.length - 1];
    const rows = [];
    const state = (label, kind) =>
      `<span class="metric-state metric-state-${kind}">${escapeHtml(label)}</span>`;
    const row = (sensor, statusHtml, message, graph, title = sensor) =>
      `<tr><td><span class="device-sensor-name" title="${escapeHtml(title)}">${escapeHtml(sensor)}</span></td>
        <td>${statusHtml}</td><td><span class="device-metric-message" title="${escapeHtml(message)}">${escapeHtml(message)}</span></td>
        <td class="device-graph-cell">${graph}</td></tr>`;
    const alertMessage = (key) => {
      const alert = alertByKey.get(key);
      return alert ? `Alert limit ${Number(alert.threshold).toFixed(1)}%` : "No alert limit";
    };
    const thresholdState = (key) => {
      const alert = alertByKey.get(key);
      return alert?.active
        ? state("Alert", "alert")
        : state("OK", "ok");
    };
    const cpu = clamp(device.cpu_percent);
    rows.push(row(
      "Device",
      `<span class="status-pill ${statusClass}"><i></i>${status}</span>`,
      `${device.platform || "Unknown platform"} · ${addresses.length ? addresses.join(", ") : "IP not reported"} · collected ${formatAge(device.collected_at).label}`,
      '<span class="sparkline-empty">–</span>'
    ));
    rows.push(row(
      "CPU usage",
      thresholdState("cpu_percent"),
      `${cpu.toFixed(1)}% · ${alertMessage("cpu_percent")}`,
      renderSparkline(samples.map((sample) => clamp(sample.cpu_percent)), "CPU", "#4482c6", 100)
    ));
    const memory = clamp(device.ram_percent);
    rows.push(row(
      "Memory",
      thresholdState("ram_percent"),
      `${memory.toFixed(1)}% · ${formatBytes(device.ram_used)} / ${formatBytes(device.ram_total)} · ${alertMessage("ram_percent")}`,
      renderSparkline(samples.map((sample) => clamp(sample.ram_percent)), "Memory", "#8463d4", 100)
    ));
    disks.forEach((disk) => {
      const key = `disk:${disk.mountpoint}`;
      const percentUsed = clamp(disk.percent);
      const alert = alertByKey.get(key);
      const diskSeries = samples.map((sample) => {
        const historicDisk = (Array.isArray(sample.disks) ? sample.disks : [])
          .find((item) => item.mountpoint === disk.mountpoint);
        return historicDisk ? clamp(historicDisk.percent) : null;
      }).filter((value) => value !== null);
      rows.push(row(
        `Disk · ${disk.mountpoint}`,
        thresholdState(key),
        `${percentUsed.toFixed(1)}% · ${formatBytes(disk.used)} / ${formatBytes(disk.total)} · ${alert ? `limit ${Number(alert.threshold).toFixed(1)}%` : "No alert limit"}`,
        renderSparkline(diskSeries, `Disk ${disk.mountpoint}`, "#dc8c38", 100),
        `Disk ${disk.mountpoint}`
      ));
    });
    rows.push(row(
      "Network received (RX)",
      state(latestRate ? "OK" : "Waiting", latestRate ? "ok" : "muted"),
      latestRate
        ? `${formatBytes(latestRate.rx)}/s · ${formatBytes(device.net_bytes_recv)} total received`
        : "Throughput requires at least two valid samples",
      renderSparkline(networkRates.map((sample) => sample.rx), "Network receive", "#269967")
    ));
    rows.push(row(
      "Network sent (TX)",
      state(latestRate ? "OK" : "Waiting", latestRate ? "ok" : "muted"),
      latestRate
        ? `${formatBytes(latestRate.tx)}/s · ${formatBytes(device.net_bytes_sent)} total sent`
        : "Throughput requires at least two valid samples",
      renderSparkline(networkRates.map((sample) => sample.tx), "Network transmit", "#269967")
    ));
    rows.push(row(
      "Docker containers",
      device.docker_available ? state("OK", "ok") : state("Unavailable", "muted"),
      device.docker_available
        ? `${Number(device.containers_running) || 0} running · ${Number(device.containers_stopped) || 0} stopped`
        : "Container metrics are unavailable",
      '<span class="sparkline-empty">–</span>'
    ));
    document.getElementById("device-detail-title").textContent = device.hostname;
    document.getElementById("device-detail-subtitle").textContent =
      `${device.platform || "Unknown platform"} · Host ID ${device.host_id} · Last report ${formatAge(device.collected_at).detail || "unknown"}`;
    document.getElementById("device-detail-metrics").innerHTML = rows.join("");
    const diskMounts = [...new Set(samples.flatMap((sample) =>
      (Array.isArray(sample.disks) ? sample.disks : []).map((disk) => disk.mountpoint)))];
    document.getElementById("device-history-charts").innerHTML = samples.length
      ? [
        renderHistoryChart(samples, "cpu_percent", "CPU", "#4482c6"),
        renderHistoryChart(samples, "ram_percent", "Memory", "#8463d4"),
        ...diskMounts.map((mountpoint) => renderHistoryChart(samples, `disk:${mountpoint}`, `Disk ${mountpoint}`, "#dc8c38")),
        renderNetworkHistoryChart(networkRates, "rx", "Network received (RX)", "#269967"),
        renderNetworkHistoryChart(networkRates, "tx", "Network sent (TX)", "#4482c6")
      ].filter(Boolean).join("") || '<p class="empty-state">No metric history is available for this period.</p>'
      : '<p class="empty-state">No metric history is available for this period.</p>';
    renderDeviceThresholds(device, alertData);
    const containers = Array.isArray(device.containers) ? device.containers : [];
    document.getElementById("device-container-rows").innerHTML = containers.length
      ? containers.map((container) => `<tr><td>${escapeHtml(container.name)}</td><td>${escapeHtml(container.image)}</td><td>${escapeHtml(container.state)}</td><td>${escapeHtml(container.status)}</td></tr>`).join("")
      : `<tr><td colspan="4" class="empty-state">${device.docker_available ? "No containers reported." : "Container metrics are unavailable on this device."}</td></tr>`;
  }

  function renderDeviceThresholds(device, alertData) {
    const thresholds = alertData.thresholds || { cpu_percent: null, ram_percent: null, disks: {} };
    const alerts = new Map((Array.isArray(alertData.alerts) ? alertData.alerts : [])
      .map((alert) => [alert.metric_key, alert]));
    const fields = [
      { key: "cpu_percent", label: "CPU usage" },
      { key: "ram_percent", label: "Memory usage" },
      ...(Array.isArray(device.disks) ? device.disks.map((disk) => ({
        key: `disk:${disk.mountpoint}`,
        label: `Disk ${disk.mountpoint}`,
        value: thresholds.disks?.[disk.mountpoint] ?? null
      })) : [])
    ];
    document.getElementById("device-threshold-fields").innerHTML = fields.map((field) => {
      const value = field.value ?? thresholds[field.key] ?? null;
      const alert = alerts.get(field.key);
      return `<label class="threshold-field">
        <span title="${escapeHtml(field.label)}">${escapeHtml(field.label)}${alert?.active ? ' <em class="threshold-active">Active</em>' : ""}</span>
        <span class="threshold-input-wrap"><input type="number" min="1" max="100" step="0.1" inputmode="decimal" data-threshold-key="${escapeHtml(field.key)}" value="${value === null ? "" : escapeHtml(value)}" placeholder="Off"><b>%</b></span>
      </label>`;
    }).join("");
    const activeCount = [...alerts.values()].filter((alert) => alert.active).length;
    document.getElementById("device-threshold-status").textContent =
      activeCount ? `${activeCount} active threshold alerts.` : "No active threshold alerts.";
  }

  async function refreshDeviceDetail() {
    if (!selectedDeviceId || !dashboardStarted) return;
    const device = devices.find((item) => item.host_id === selectedDeviceId);
    if (!device) return;
    const requestId = ++deviceDetailRequest;
    const hours = document.getElementById("device-history-range").value;
    const base = `/api.php?endpoint=hosts/${encodeURIComponent(selectedDeviceId)}`;
    try {
      const [historyResponse, alertsResponse] = await Promise.all([
        fetch(`${base}/history&hours=${encodeURIComponent(hours)}`, { headers: { Accept: "application/json" }, cache: "no-store" }),
        fetch(`${base}/alerts`, { headers: { Accept: "application/json" }, cache: "no-store" })
      ]);
      if (historyResponse.status === 401 || alertsResponse.status === 401) showAuthScreen();
      const [history, alerts] = await Promise.all([historyResponse.json(), alertsResponse.json()]);
      if (!historyResponse.ok) throw new Error(history.error || `History API responded with HTTP ${historyResponse.status}`);
      if (!alertsResponse.ok) throw new Error(alerts.error || `Alert API responded with HTTP ${alertsResponse.status}`);
      if (requestId !== deviceDetailRequest || selectedDeviceId !== device.host_id) return;
      renderDeviceDetail(device, Array.isArray(history.samples) ? history.samples : [], alerts);
    } catch (error) {
      if (requestId !== deviceDetailRequest) return;
      document.getElementById("device-history-charts").innerHTML =
        `<p class="empty-state">Could not load device history: ${escapeHtml(error.message)}</p>`;
      showToast(`Could not load device details: ${error.message}`, true);
    }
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
    const alertCount = devices.reduce((sum, device) =>
      sum + (Array.isArray(device.threshold_alerts) ? device.threshold_alerts.filter((alert) => alert.active).length : 0), 0);
    document.getElementById("overview-metric-alerts").textContent = alertCount;
    updateNotifications();
    updateOverviewHighlights();
    renderOverviewAlerts();
    render();
    if (networkMapLoaded && !mapDirty) renderNetworkMap(networkMap);
  }

  function renderOverviewAlerts() {
    const alertRows = devices.flatMap((device) => {
      const [deviceState, statusClass] = deviceStatus(device);
      const rows = [];
      if (deviceState !== "Online") {
        rows.push(`<tr>
          <td><a class="device-title device-link" href="#device/${encodeURIComponent(device.host_id)}">${escapeHtml(device.hostname)}</a></td>
          <td>Device status</td>
          <td>Last data received ${escapeHtml(formatAge(device.collected_at).label)}</td>
          <td><span class="status-pill ${statusClass}"><i></i>${deviceState}</span></td>
        </tr>`);
      }
      (Array.isArray(device.threshold_alerts) ? device.threshold_alerts : [])
        .filter((alert) => alert.active)
        .forEach((alert) => {
          const metricKey = String(alert.metric_key ?? "Unknown metric");
          const label = metricKey === "cpu_percent"
            ? "CPU usage"
            : metricKey === "ram_percent"
              ? "Memory usage"
              : metricKey.startsWith("disk:")
                ? `Disk · ${metricKey.slice(5)}`
                : metricKey;
          const value = Number(alert.value);
          const threshold = Number(alert.threshold);
          const details = `${Number.isFinite(value) ? `${value.toFixed(1)}%` : "–"} · limit ${Number.isFinite(threshold) ? `${threshold.toFixed(1)}%` : "–"}`;
          rows.push(`<tr>
            <td><a class="device-title device-link" href="#device/${encodeURIComponent(device.host_id)}">${escapeHtml(device.hostname)}</a></td>
            <td>${escapeHtml(label)}</td>
            <td>${details}</td>
            <td><span class="overview-alert-active">Active</span></td>
          </tr>`);
        });
      return rows;
    });
    document.getElementById("overview-alert-total").textContent =
      `${alertRows.length} ${alertRows.length === 1 ? "alert" : "alerts"}`;
    document.getElementById("overview-alert-rows").innerHTML = alertRows.length
      ? alertRows.join("")
      : '<tr><td colspan="4" class="empty-state">No current alerts.</td></tr>';
  }

  function renderOverviewSoftwareUpdates() {
    const updates = softwarePackages.filter((item) => item.update_status === "available");
    document.getElementById("overview-update-total").textContent =
      `${updates.length} ${updates.length === 1 ? "update" : "updates"}`;
    document.getElementById("overview-update-rows").innerHTML = updates.length
      ? updates.map(({ device, ...item }) => `<tr>
          <td><a class="device-title device-link" href="#device/${encodeURIComponent(device.host_id)}">${escapeHtml(device.hostname)}</a></td>
          <td class="software-name">${escapeHtml(item.name)}</td>
          <td class="software-version">${escapeHtml(item.version)}</td>
          <td class="software-version">${escapeHtml(item.latest_version || "–")}</td>
        </tr>`).join("")
      : '<tr><td colspan="4" class="empty-state">No missing software updates.</td></tr>';
  }

  function updateOverviewHighlights() {
    document.getElementById("overview-device-alerts").textContent =
      devices.filter((device) => deviceStatus(device)[0] !== "Online").length;
    document.getElementById("overview-software-updates").textContent =
      softwareDataLoaded ? softwareUpdates : "–";
    document.getElementById("overview-firewall-decisions").textContent = firewallDataLoaded
      ? firewalls.reduce((sum, firewall) => sum + (Number(firewall.active_decisions) || 0), 0)
      : "–";
  }

  function renderFirewall(data) {
    firewalls = Array.isArray(data.firewalls) ? data.firewalls : [];
    firewallDataLoaded = true;
    document.getElementById("nav-firewall-count").textContent = firewalls.length;
    const decisions = firewalls.reduce((sum, firewall) => sum + (Number(firewall.active_decisions) || 0), 0);
    const alerts = firewalls.reduce((sum, firewall) => sum + (Number(firewall.alerts_total) || 0), 0);
    const bouncers = firewalls.reduce((sum, firewall) => sum + (Number(firewall.bouncers_total) || 0), 0);
    document.getElementById("firewall-decisions").textContent = decisions;
    document.getElementById("firewall-alerts").textContent = alerts;
    document.getElementById("firewall-bouncers").textContent = bouncers;
    document.getElementById("firewall-host-total").textContent = `${firewalls.length} ${firewalls.length === 1 ? "Host" : "Hosts"}`;
    updateOverviewHighlights();
    if (networkMapLoaded && !mapDirty) renderNetworkMap(networkMap);
    const rows = document.getElementById("firewall-rows");
    const decisionRows = document.getElementById("decision-rows");
    if (!firewalls.length) {
      rows.innerHTML = '<tr><td colspan="6" class="empty-state">No CrowdSec data available yet. Check the collector upload and server logs.</td></tr>';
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

  function renderSoftware(data) {
    softwareDevices = Array.isArray(data.devices) ? data.devices : [];
    softwareDataLoaded = true;
    softwarePackages = softwareDevices.flatMap((device) =>
      (Array.isArray(device.software) ? device.software : []).map((item) => ({ ...item, device })));
    softwareUpdates = softwarePackages.filter((item) => item.update_status === "available").length;
    const checkedDevices = softwareDevices.filter((device) => device.scan_status === "checked").length;
    const reportingDevices = softwareDevices.filter((device) =>
      device.scan_status !== "unsupported" && device.scan_status !== "unavailable").length;
    document.getElementById("software-total").textContent = softwarePackages.length;
    document.getElementById("software-updates").textContent = softwareUpdates;
    document.getElementById("software-devices").textContent = reportingDevices;
    document.getElementById("software-checks").textContent = checkedDevices;
    document.getElementById("nav-software-count").textContent = softwareUpdates;
    updateOverviewHighlights();
    renderSoftwareTable();
    renderOverviewSoftwareUpdates();
  }

  function renderSoftwareTable() {
    const rows = document.getElementById("software-rows");
    const query = document.getElementById("software-filter").value.trim().toLocaleLowerCase("en");
    const status = document.getElementById("software-status-filter").value;
    const filtered = softwarePackages.filter(({ device, ...item }) => {
      const matchesStatus = status === "all" || item.update_status === status;
      const matchesQuery = !query || [
        device.hostname, device.platform, item.name, item.version, item.latest_version, item.update_status
      ].some((value) => String(value ?? "").toLocaleLowerCase("en").includes(query));
      return matchesStatus && matchesQuery;
    });
    const direction = softwareSort.direction === "asc" ? 1 : -1;
    filtered.sort((left, right) => {
      const leftValue = softwareSort.key === "device" ? left.device.hostname : left[softwareSort.key];
      const rightValue = softwareSort.key === "device" ? right.device.hostname : right[softwareSort.key];
      return String(leftValue ?? "").localeCompare(String(rightValue ?? ""), "en", {
        numeric: true,
        sensitivity: "base"
      }) * direction;
    });
    const pageSizeValue = document.getElementById("software-page-size").value;
    const pageSize = pageSizeValue === "all" ? Math.max(filtered.length, 1) : Number(pageSizeValue);
    const pageCount = Math.max(1, Math.ceil(filtered.length / pageSize));
    softwarePage = Math.min(softwarePage, pageCount);
    const start = (softwarePage - 1) * pageSize;
    const pageItems = filtered.slice(start, start + pageSize);
    const rangeStart = filtered.length ? start + 1 : 0;
    const rangeEnd = Math.min(start + pageItems.length, filtered.length);
    document.getElementById("software-results").textContent =
      `${rangeStart}–${rangeEnd} of ${filtered.length} ${filtered.length === 1 ? "application" : "applications"}`;
    document.getElementById("software-page-status").textContent = `Page ${softwarePage} of ${pageCount}`;
    document.getElementById("software-page-previous").disabled = softwarePage <= 1;
    document.getElementById("software-page-next").disabled = softwarePage >= pageCount;
    document.querySelectorAll(".software-sort").forEach((button) => {
      const header = button.closest("th");
      const active = button.dataset.sort === softwareSort.key;
      header.setAttribute("aria-sort", active
        ? softwareSort.direction === "asc" ? "ascending" : "descending"
        : "none");
      button.querySelector("span").textContent = active
        ? softwareSort.direction === "asc" ? "↑" : "↓"
        : "↕";
    });
    if (!filtered.length) {
      const message = softwarePackages.length
        ? "No applications match these filters."
        : softwareDevices.length
          ? "No applications are present in the reported inventory."
          : "No software inventory has been received yet.";
      rows.innerHTML = `<tr><td colspan="5" class="empty-state">${message}</td></tr>`;
      return;
    }
    rows.innerHTML = pageItems.map(({ device, ...item }) => {
      const state = item.update_status === "available"
        ? '<span class="software-update available">Update available</span>'
        : item.update_status === "up_to_date"
          ? '<span class="software-update current">Up to date</span>'
          : '<span class="software-update unknown">Unknown</span>';
      return `<tr>
        <td><div class="software-device">${escapeHtml(device.hostname)}<span>${escapeHtml(device.platform || "")}</span></div></td>
        <td class="software-name">${escapeHtml(item.name)}</td>
        <td class="software-version">${escapeHtml(item.version)}</td>
        <td class="software-version">${escapeHtml(item.latest_version || "–")}</td>
        <td>${state}</td>
      </tr>`;
    }).join("");
  }

  async function refreshSoftware(showMessage = false) {
    try {
      const response = await fetch("/api.php?endpoint=software", {
        headers: { Accept: "application/json" },
        cache: "no-store"
      });
      if (response.status === 401) showAuthScreen();
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || `API responded with HTTP ${response.status}`);
      renderSoftware(data);
    } catch (error) {
      if (!softwareDevices.length) {
        document.getElementById("software-rows").innerHTML =
          `<tr><td colspan="5" class="empty-state">Could not load software inventory: ${escapeHtml(error.message)}</td></tr>`;
      }
      if (!softwareDataLoaded) {
        document.getElementById("overview-update-total").textContent = "Unavailable";
        document.getElementById("overview-update-rows").innerHTML =
          `<tr><td colspan="4" class="empty-state">Could not load software updates: ${escapeHtml(error.message)}</td></tr>`;
      }
      if (showMessage) showToast(`Could not load software inventory: ${error.message}`, true);
    }
  }

  async function refreshFirewall(showMessage = false) {
    try {
      const response = await fetch("/api.php?endpoint=firewall", { headers: { Accept: "application/json" }, cache: "no-store" });
      if (response.status === 401) showAuthScreen();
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
    networkMap = { nodes: nodes.map((node) => ({ ...node })), links: links.map((link) => ({ ...link })) };
    document.getElementById("map-node-count").textContent = `${nodes.length} ${nodes.length === 1 ? "device" : "devices"}`;
    document.getElementById("map-link-count").textContent = `${links.length} ${links.length === 1 ? "connection" : "connections"}`;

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
      const selected = selectedMapLink === validLinks.indexOf(link) ? " selected" : "";
      return `<g class="map-link${selected}" data-link-index="${validLinks.indexOf(link)}"><line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}"></line>${label}</g>`;
    }).join("");
    const shapes = validNodes.map((node) => {
      const [typeLabel, icon] = nodeTypes[node.type];
      const x = Number(node.x);
      const y = Number(node.y);
      const selected = selectedMapNode === node.id ? " selected" : "";
      const device = devices.find((item) => item.host_id === node.host_id)
        || firewalls.find((item) => item.host_id === node.host_id);
      const addresses = Array.isArray(device?.ip_addresses) ? device.ip_addresses : [];
      const fullAddressLabel = addresses.length ? addresses.join(" · ") : node.host_id ? "IP not reported" : "No collector linked";
      const addressLabel = fullAddressLabel.length > 24
        ? `${fullAddressLabel.slice(0, 21)}…`
        : fullAddressLabel;
      const displayLabel = node.label.length > 22 ? `${node.label.slice(0, 21)}…` : node.label;
      const status = device ? `<circle class="map-node-status ${deviceStatus(device)[1]}" cx="${x + 77}" cy="${y - 28}" r="4"></circle>` : "";
      const nodeLabel = `${node.label}, ${typeLabel}${addresses.length ? `, ${addresses.join(", ")}` : ""}`;
      return `<g class="map-node ${node.type}${selected}" data-node-id="${escapeHtml(node.id)}" tabindex="0" role="button" aria-label="${escapeHtml(nodeLabel)}">
        <title>${escapeHtml(nodeLabel)}</title>
        <rect class="map-node-card" x="${x - 92}" y="${y - 42}" width="184" height="84" rx="11"></rect>
        <rect class="map-node-accent" x="${x - 92}" y="${y - 30}" width="3" height="60" rx="1.5"></rect>
        <circle class="map-node-icon-bg" cx="${x - 70}" cy="${y - 17}" r="11"></circle>
        <text class="map-node-icon" x="${x - 70}" y="${y - 13}">${icon}</text>
        <text class="map-node-label" x="${x - 51}" y="${y - 18}">${escapeHtml(displayLabel)}</text>
        <text class="map-node-type" x="${x - 51}" y="${y - 3}">${typeLabel}</text>
        <rect class="map-node-address-bg" x="${x - 51}" y="${y + 7}" width="126" height="19" rx="4"></rect>
        <text class="map-node-address" x="${x - 45}" y="${y + 20}">${escapeHtml(addressLabel)}</text>
        ${status}
      </g>`;
    }).join("");
    document.getElementById("network-map-content").innerHTML =
      `<svg class="network-map-svg" viewBox="0 0 1000 600" role="img" aria-label="Network map with ${validNodes.length} nodes and ${validLinks.length} links">${lines}${shapes}${validNodes.length ? "" : '<text class="map-empty-label" x="500" y="300">Add a device to start your network map</text>'}</svg>`;
    updateMapEditor();
  }

  async function refreshNetworkMap() {
    try {
      const response = await fetch("/api.php?endpoint=network-map", { headers: { Accept: "application/json" }, cache: "no-store" });
      if (response.status === 401) showAuthScreen();
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || `API antwortet mit HTTP ${response.status}`);
      renderNetworkMap(data);
      networkMapLoaded = true;
      updateMapEditor();
      document.getElementById("map-editor-status").textContent = "Drag devices to arrange them.";
    } catch (error) {
      const content = document.getElementById("network-map-content");
      content.innerHTML = `<p class="empty-state">Could not load network topology: ${escapeHtml(error.message)}</p>`;
      document.getElementById("map-editor-status").textContent = "Map unavailable.";
    }
  }

    let pendingUsername = "";

    function showAuthScreen() {
      dashboardStarted = false;
      document.getElementById("collector-key-result").hidden = true;
      document.getElementById("collector-key-value").textContent = "";
      document.getElementById("topbar").hidden = true;
      document.getElementById("app-shell").hidden = true;
      document.getElementById("auth-screen").hidden = false;
      document.getElementById("auth-title").textContent = "Sign in";
      document.getElementById("auth-description").textContent = "Sign in to view your infrastructure data.";
      document.getElementById("auth-help").hidden = false;
      document.getElementById("auth-form").hidden = false;
      document.getElementById("required-password-form").hidden = true;
      document.getElementById("auth-submit").textContent = "Sign in";
      document.getElementById("auth-password").value = "";
      document.getElementById("required-password-form").reset();
      document.getElementById("auth-error").hidden = true;
      document.getElementById("auth-error").textContent = "";
      document.getElementById("auth-username").focus();
    }

    function showPasswordChangeScreen(username) {
      pendingUsername = username;
      dashboardStarted = false;
      document.getElementById("topbar").hidden = true;
      document.getElementById("app-shell").hidden = true;
      document.getElementById("auth-screen").hidden = false;
      document.getElementById("auth-title").textContent = "Change your temporary password";
      document.getElementById("auth-description").textContent =
        "Your administrator account must have a new password before you can access the dashboard.";
      document.getElementById("auth-help").hidden = true;
      document.getElementById("auth-form").hidden = true;
      document.getElementById("required-password-form").hidden = false;
      document.getElementById("required-password-form").reset();
      document.getElementById("required-password-error").hidden = true;
      document.getElementById("required-password-error").textContent = "";
      document.getElementById("required-current-password").focus();
    }

    function showDashboard(username) {
      document.getElementById("auth-screen").hidden = true;
      document.getElementById("auth-form").hidden = false;
      document.getElementById("required-password-form").hidden = true;
      document.getElementById("topbar").hidden = false;
      document.getElementById("app-shell").hidden = false;
      document.getElementById("topbar-username").textContent = username;
      dashboardStarted = true;
      if (dashboardInitialized) {
        refresh();
        return;
      }
      dashboardInitialized = true;
      startDashboard();
    }

    async function loadSettings() {
      try {
        const response = await fetch("/settings", { headers: { Accept: "application/json" }, cache: "no-store" });
        if (response.status === 401) showAuthScreen();
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || `API responded with HTTP ${response.status}`);
        renderCollectorKeys(data.keys);
        renderCountryPolicy(data.country_policy, data.country_codes);
        document.getElementById("webhook-url").value = data.webhook_url || "";
        document.getElementById("webhook-status").textContent = data.webhook_url
          ? "Webhook configured. Alerts are sent when a threshold changes state."
          : "No webhook configured.";
        document.getElementById("webhook-test").disabled = !data.webhook_url;
      } catch (error) {
        document.getElementById("collector-key-rows").innerHTML =
          `<tr><td colspan="4" class="empty-state">Could not load collector keys: ${escapeHtml(error.message)}</td></tr>`;
        showToast(`Could not load settings: ${error.message}`, true);
      }
    }

    function renderCollectorKeys(keys) {
      const rows = document.getElementById("collector-key-rows");
      const safeKeys = Array.isArray(keys) ? keys : [];
      rows.innerHTML = safeKeys.length ? safeKeys.map((key) => {
        const created = new Date(key.created_at);
        const used = key.last_used_at ? new Date(key.last_used_at) : null;
        const createdText = Number.isNaN(created.getTime()) ? "Unknown" : created.toLocaleString();
        const usedText = !used ? "Never" : Number.isNaN(used.getTime()) ? "Unknown" : used.toLocaleString();
        return `<tr>
          <td>${escapeHtml(key.host_id)}</td><td>${escapeHtml(createdText)}</td><td>${escapeHtml(usedText)}</td>
          <td><button class="button button-outline revoke-key" type="button" data-key-id="${Number(key.id)}">Revoke</button></td>
        </tr>`;
      }).join("") : '<tr><td colspan="4" class="empty-state">No collector keys have been created.</td></tr>';
    }

    function renderCountryPolicy(policy, codes) {
      countryPolicyEnabled = policy?.enabled !== false;
      countryPolicyMode = policy?.mode === "blocklist" ? "blocklist" : "allowlist";
      countrySelection = new Set(Array.isArray(policy?.countries) ? policy.countries : []);
      countryCodes = (Array.isArray(codes) ? codes : []).map((code) => ({
        code,
        name: countryNames.of(code) || code
      })).sort((a, b) => a.name.localeCompare(b.name, "en"));
      document.getElementById("country-policy-enabled").checked = countryPolicyEnabled;
      document.getElementById("country-policy-controls").disabled = !countryPolicyEnabled;
      document.getElementById("country-policy-mode").value = countryPolicyMode;
      renderCountryOptions();
      updateCountryPolicyHelp();
    }

    function renderCountryOptions() {
      const filter = document.getElementById("country-filter").value.trim().toLocaleLowerCase("en");
      const matchingCountries = countryCodes.filter((country) =>
        `${country.name} ${country.code}`.toLocaleLowerCase("en").includes(filter));
      document.getElementById("country-options").innerHTML = matchingCountries.map((country) => `
        <label class="country-option">
          <input type="checkbox" value="${country.code}"${countrySelection.has(country.code) ? " checked" : ""}>
          <span>${escapeHtml(country.name)} (${country.code})</span>
        </label>`).join("") || '<span class="software-note">No matching countries.</span>';
    }

    function updateCountryPolicyHelp() {
      const selectedCount = countrySelection.size;
      const selectedLabel = `${selectedCount} ${selectedCount === 1 ? "country" : "countries"} selected`;
      document.getElementById("country-policy-state").textContent = countryPolicyEnabled
        ? "Country checks are active for collector uploads."
        : "Country checks are disabled. Uploads from any country may be accepted, but a valid collector key is still required.";
      document.getElementById("country-policy-help").textContent = !countryPolicyEnabled
        ? "Saved country rules will be kept and can be re-enabled later."
        : countryPolicyMode === "allowlist"
          ? `${selectedLabel}. Uploads from all other countries are blocked.`
          : `${selectedLabel}. Uploads from all other countries are allowed.`;
      document.getElementById("country-selection-count").textContent = selectedLabel;
      document.getElementById("country-select-de-ch").textContent = countryPolicyMode === "allowlist"
        ? "Select Germany + Switzerland"
        : "Select Germany + Switzerland to block";
    }

    document.getElementById("country-policy-enabled").addEventListener("change", (event) => {
      countryPolicyEnabled = event.target.checked;
      document.getElementById("country-policy-controls").disabled = !countryPolicyEnabled;
      updateCountryPolicyHelp();
    });
    document.getElementById("country-policy-mode").addEventListener("change", (event) => {
      if (countryPolicyMode !== event.target.value) {
        countrySelection.clear();
        renderCountryOptions();
        showToast("Selection cleared because the policy meaning changed.");
      }
      countryPolicyMode = event.target.value;
      updateCountryPolicyHelp();
    });
    document.getElementById("country-filter").addEventListener("input", renderCountryOptions);
    document.getElementById("country-options").addEventListener("change", (event) => {
      const checkbox = event.target.closest('input[type="checkbox"]');
      if (!checkbox) return;
      if (checkbox.checked) countrySelection.add(checkbox.value);
      else countrySelection.delete(checkbox.value);
      updateCountryPolicyHelp();
    });
    document.getElementById("country-select-de-ch").addEventListener("click", () => {
      countrySelection = new Set(["DE", "CH"]);
      renderCountryOptions();
      updateCountryPolicyHelp();
    });
    document.getElementById("country-clear").addEventListener("click", () => {
      countrySelection.clear();
      renderCountryOptions();
      updateCountryPolicyHelp();
    });
    document.getElementById("country-policy-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      const button = document.getElementById("country-policy-save");
      button.disabled = true;
      try {
        const result = await settingsAction({
          action: "set_country_policy",
          enabled: countryPolicyEnabled,
          mode: countryPolicyMode,
          countries: [...countrySelection].sort()
        });
        renderCountryPolicy(result.country_policy, countryCodes.map((country) => country.code));
        showToast("Upload country policy saved.");
      } catch (error) {
        showToast(`Could not save country policy: ${error.message}`, true);
      } finally {
        button.disabled = false;
      }
    });

    async function settingsAction(data) {
      const response = await fetch("/settings", {
        method: "POST",
        headers: { Accept: "application/json", "Content-Type": "application/json" },
        body: JSON.stringify(data)
      });
      if (response.status === 401) showAuthScreen();
      let result;
      try { result = await response.json(); } catch { result = {}; }
      if (!response.ok) throw new Error(result.error || `API responded with HTTP ${response.status}`);
      return result;
    }

    document.getElementById("collector-key-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      const hostId = document.getElementById("collector-host-id").value.trim();
      try {
        const result = await settingsAction({ action: "create_key", host_id: hostId });
        document.getElementById("collector-key-value").textContent = result.token;
        document.getElementById("collector-key-result").hidden = false;
        document.getElementById("collector-host-id").value = "";
        await loadSettings();
        showToast(`Access key created for ${result.host_id}.`);
      } catch (error) {
        showToast(`Could not create collector key: ${error.message}`, true);
      }
    });

    document.getElementById("collector-key-rows").addEventListener("click", async (event) => {
      const button = event.target.closest(".revoke-key");
      if (!button) return;
      if (!window.confirm("Revoke this collector key? The collector will no longer be able to upload.")) return;
      try {
        await settingsAction({ action: "revoke_key", id: Number(button.dataset.keyId) });
        await loadSettings();
        showToast("Collector key revoked.");
      } catch (error) {
        showToast(`Could not revoke collector key: ${error.message}`, true);
      }
    });

    document.getElementById("copy-collector-key").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(document.getElementById("collector-key-value").textContent);
        showToast("Collector key copied.");
      } catch {
        showToast("Could not copy the key. Select and copy it manually.", true);
      }
    });

    document.getElementById("password-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      try {
        await settingsAction({
          action: "change_password",
          current_password: document.getElementById("current-password").value,
          new_password: document.getElementById("new-password").value
        });
        event.target.reset();
        showToast("Password updated. Other sessions have been signed out.");
      } catch (error) {
        showToast(`Could not update password: ${error.message}`, true);
      }
    });

    document.getElementById("webhook-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      const button = document.getElementById("webhook-save");
      button.disabled = true;
      try {
        const url = document.getElementById("webhook-url").value.trim();
        await settingsAction({ action: "set_webhook", url });
        document.getElementById("webhook-status").textContent = url
          ? "Webhook saved. Alerts are sent when a threshold changes state."
          : "Webhook disabled.";
        document.getElementById("webhook-test").disabled = !url;
        showToast(url ? "Alert webhook saved." : "Alert webhook disabled.");
      } catch (error) {
        showToast(`Could not save webhook: ${error.message}`, true);
      } finally {
        button.disabled = false;
      }
    });

    document.getElementById("webhook-test").addEventListener("click", async () => {
      const button = document.getElementById("webhook-test");
      button.disabled = true;
      try {
        await settingsAction({ action: "test_webhook" });
        showToast("Webhook test delivered.");
      } catch (error) {
        showToast(`Webhook test failed: ${error.message}`, true);
      } finally {
        button.disabled = false;
      }
    });

    document.getElementById("device-threshold-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      if (!selectedDeviceId) return;
      const button = document.getElementById("device-threshold-save");
      const thresholds = { cpu_percent: null, ram_percent: null, disks: {} };
      document.querySelectorAll("[data-threshold-key]").forEach((input) => {
        const value = input.value.trim() === "" ? null : Number(input.value);
        const key = input.dataset.thresholdKey;
        if (key === "cpu_percent" || key === "ram_percent") thresholds[key] = value;
        else thresholds.disks[key.slice(5)] = value;
      });
      button.disabled = true;
      try {
        await settingsAction({
          action: "set_host_thresholds",
          host_id: selectedDeviceId,
          thresholds
        });
        showToast("Device alert limits saved.");
        await refresh();
      } catch (error) {
        showToast(`Could not save alert limits: ${error.message}`, true);
      } finally {
        button.disabled = false;
      }
    });

  function updateMapEditor() {
    const save = document.getElementById("map-save");
    const connect = document.getElementById("map-connect");
    const editLink = document.getElementById("map-edit-link");
    const remove = document.getElementById("map-delete");
    document.getElementById("map-add-node").disabled = !networkMapLoaded || mapSaving;
    save.disabled = !networkMapLoaded || !mapDirty || mapSaving;
    connect.disabled = !networkMapLoaded || mapSaving;
    connect.classList.toggle("active", mapConnectMode);
    connect.setAttribute("aria-pressed", String(mapConnectMode));
    document.getElementById("network-map-content").classList.toggle("connect-mode", mapConnectMode);
    editLink.disabled = !networkMapLoaded || selectedMapLink === null || mapSaving;
    remove.disabled = !networkMapLoaded || (selectedMapNode === null && selectedMapLink === null) || mapSaving;
    if (mapDirty) {
      document.getElementById("map-editor-status").textContent = "Unsaved changes";
    } else if (mapConnectMode) {
      document.getElementById("map-editor-status").textContent =
        mapConnectStart ? "Choose another device to connect." : "Choose the first device.";
    } else if (networkMapLoaded) {
      document.getElementById("map-editor-status").textContent = "Changes saved.";
    }
  }

  function markMapChanged() {
    mapDirty = true;
    updateMapEditor();
  }

  function openMapNodeDialog(node = null) {
    if (!node && networkMap.nodes.length >= 100) {
      showToast("The map is limited to 100 devices.", true);
      return;
    }
    mapEditNodeId = node ? node.id : null;
    document.getElementById("map-dialog-title").textContent = node ? "Edit device" : "Add device";
    document.getElementById("map-dialog-save").textContent = node ? "Save device" : "Add device";
    document.getElementById("map-node-label").value = node ? node.label : "";
    const hostSelect = document.getElementById("map-node-host");
    hostSelect.innerHTML = '<option value="">Not linked to a collector</option>' + [...devices, ...firewalls].map((device) =>
      `<option value="${escapeHtml(device.host_id)}">${escapeHtml(`${device.hostname} (${device.host_id})`)}</option>`
    ).join("");
    hostSelect.value = node?.host_id || "";
    document.getElementById("map-node-type").value = node ? node.type : "server";
    document.getElementById("map-node-dialog").showModal();
    document.getElementById("map-node-label").focus();
  }

  function addMapLink(from, to) {
    if (from === to) {
      showToast("Choose two different devices.", true);
      return;
    }
    if (networkMap.links.length >= 250) {
      showToast("The map is limited to 250 connections.", true);
      return;
    }
    const duplicate = networkMap.links.some((link) =>
      (link.from === from && link.to === to) || (link.from === to && link.to === from));
    if (duplicate) {
      showToast("Those devices are already connected.", true);
      return;
    }
    networkMap.links.push({ from, to, label: "" });
    selectedMapNode = null;
    selectedMapLink = networkMap.links.length - 1;
    mapConnectMode = false;
    mapConnectStart = null;
    markMapChanged();
    renderNetworkMap(networkMap);
  }

  function selectMapNode(id) {
    selectedMapNode = id;
    selectedMapLink = null;
    renderNetworkMap(networkMap);
  }

  function deleteMapSelection() {
    if (selectedMapNode !== null) {
      networkMap.nodes = networkMap.nodes.filter((node) => node.id !== selectedMapNode);
      networkMap.links = networkMap.links.filter((link) =>
        link.from !== selectedMapNode && link.to !== selectedMapNode);
      selectedMapNode = null;
    } else if (selectedMapLink !== null) {
      networkMap.links.splice(selectedMapLink, 1);
      selectedMapLink = null;
    } else {
      return;
    }
    mapConnectStart = null;
    markMapChanged();
    renderNetworkMap(networkMap);
  }

  async function saveNetworkMap() {
    const button = document.getElementById("map-save");
    mapSaving = true;
    updateMapEditor();
    document.getElementById("map-editor-status").textContent = "Saving…";
    try {
      const response = await fetch("/network-map", {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json"
        },
        body: JSON.stringify(networkMap)
      });
      if (response.status === 401) showAuthScreen();
      let data;
      try {
        data = await response.json();
      } catch {
        data = {};
      }
      if (!response.ok) throw new Error(data.error || `API responded with HTTP ${response.status}`);
      mapDirty = false;
      renderNetworkMap(data);
      showToast("Network map saved.");
    } catch (error) {
      document.getElementById("map-editor-status").textContent = "Save failed.";
      showToast(`Could not save network map: ${error.message}`, true);
    } finally {
      mapSaving = false;
      updateMapEditor();
    }
  }

  const mapContent = document.getElementById("network-map-content");
  mapContent.addEventListener("pointerdown", (event) => {
    if (mapConnectMode) return;
    const nodeElement = event.target.closest(".map-node");
    if (!nodeElement) return;
    selectedMapNode = nodeElement.dataset.nodeId;
    selectedMapLink = null;
    const node = networkMap.nodes.find((item) => item.id === selectedMapNode);
    if (!node) return;
    mapDrag = {
      id: node.id,
      startX: event.clientX,
      startY: event.clientY,
      originX: Number(node.x),
      originY: Number(node.y),
      moved: false
    };
    event.preventDefault();
    mapContent.querySelectorAll(".map-node").forEach((item) =>
      item.classList.toggle("selected", item.dataset.nodeId === selectedMapNode));
    mapContent.querySelectorAll(".map-link").forEach((item) => item.classList.remove("selected"));
    updateMapEditor();
  });
  window.addEventListener("pointermove", (event) => {
    if (!mapDrag) return;
    if (Math.abs(event.clientX - mapDrag.startX) + Math.abs(event.clientY - mapDrag.startY) > 3) {
      mapDrag.moved = true;
    }
    if (!mapDrag.moved) return;
    mapJustDragged = true;
    const svg = document.querySelector(".network-map-svg");
    const rect = svg.getBoundingClientRect();
    const dx = (event.clientX - mapDrag.startX) * 1000 / rect.width;
    const dy = (event.clientY - mapDrag.startY) * 600 / rect.height;
    const node = networkMap.nodes.find((item) => item.id === mapDrag.id);
    if (!node) return;
    node.x = Math.round(Math.max(100, Math.min(900, mapDrag.originX + dx)) / 5) * 5;
    node.y = Math.round(Math.max(50, Math.min(550, mapDrag.originY + dy)) / 5) * 5;
    markMapChanged();
    renderNetworkMap(networkMap);
  });
  window.addEventListener("pointerup", () => {
    const moved = mapDrag?.moved;
    mapDrag = null;
    if (moved) setTimeout(() => { mapJustDragged = false; }, 0);
  });
  window.addEventListener("pointercancel", () => {
    mapDrag = null;
    mapJustDragged = false;
  });
  mapContent.addEventListener("click", (event) => {
    if (mapJustDragged) {
      mapJustDragged = false;
      return;
    }
    const nodeElement = event.target.closest(".map-node");
    if (nodeElement) {
      const id = nodeElement.dataset.nodeId;
      if (mapConnectMode) {
        if (!mapConnectStart) {
          mapConnectStart = id;
          selectedMapNode = id;
          renderNetworkMap(networkMap);
        } else {
          addMapLink(mapConnectStart, id);
        }
      } else {
        selectMapNode(id);
      }
      return;
    }
    const linkElement = event.target.closest(".map-link");
    if (linkElement) {
      selectedMapLink = Number(linkElement.dataset.linkIndex);
      selectedMapNode = null;
      renderNetworkMap(networkMap);
      return;
    }
    selectedMapNode = null;
    selectedMapLink = null;
    renderNetworkMap(networkMap);
  });
  mapContent.addEventListener("dblclick", (event) => {
    const nodeElement = event.target.closest(".map-node");
    if (!nodeElement) return;
    const node = networkMap.nodes.find((item) => item.id === nodeElement.dataset.nodeId);
    if (node) openMapNodeDialog(node);
  });

  document.getElementById("map-add-node").addEventListener("click", () => openMapNodeDialog());
  document.getElementById("map-node-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const label = document.getElementById("map-node-label").value.trim();
    const type = document.getElementById("map-node-type").value;
    const hostId = document.getElementById("map-node-host").value || null;
    if (!label) return;
    if (mapEditNodeId) {
      const node = networkMap.nodes.find((item) => item.id === mapEditNodeId);
      if (node) {
        node.label = label;
        node.type = type;
        node.host_id = hostId;
      }
    } else {
      const id = `node-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
      const position = networkMap.nodes.length;
      networkMap.nodes.push({
        id,
        label,
        type,
        host_id: hostId,
        x: 180 + (position % 4) * 210,
        y: 120 + (Math.floor(position / 4) % 3) * 170
      });
      selectedMapNode = id;
      selectedMapLink = null;
    }
    document.getElementById("map-node-dialog").close();
    markMapChanged();
    renderNetworkMap(networkMap);
  });
  document.getElementById("map-dialog-cancel").addEventListener("click", () =>
    document.getElementById("map-node-dialog").close());
  document.getElementById("map-connect").addEventListener("click", () => {
    mapConnectMode = !mapConnectMode;
    mapConnectStart = null;
    updateMapEditor();
  });
  document.getElementById("map-edit-link").addEventListener("click", () => {
    if (selectedMapLink === null) return;
    const link = networkMap.links[selectedMapLink];
    if (!link) return;
    const label = window.prompt("Connection label", link.label || "");
    if (label === null) return;
    link.label = label.trim().slice(0, 128);
    markMapChanged();
    renderNetworkMap(networkMap);
  });
  document.getElementById("map-delete").addEventListener("click", deleteMapSelection);
  document.getElementById("map-save").addEventListener("click", saveNetworkMap);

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
    if (!dashboardStarted) return;
    const buttons = [document.getElementById("refresh-button"), document.getElementById("refresh-button-secondary")];
    buttons.forEach((button) => { button.disabled = true; });
    try {
      const response = await fetch("/api.php?endpoint=overview", { headers: { Accept: "application/json" }, cache: "no-store" });
      if (response.status === 401) showAuthScreen();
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
      if (dashboardStarted) {
        if (!devices.length) elements.rows.innerHTML = '<tr><td colspan="9" class="empty-state">Monitoring API unavailable. Check the server logs and collector upload configuration.</td></tr>';
        showToast(`Could not load data: ${error.message}`, true);
      }
    } finally {
      buttons.forEach((button) => { button.disabled = false; });
    }
    if (!dashboardStarted) return;
    await refreshFirewall(showMessage);
    if (!dashboardStarted) return;
    await refreshSoftware(showMessage);
    if (selectedDeviceId) await refreshDeviceDetail();
  }

  function activatePage(page, scroll = true) {
    document.getElementById("overview-page").hidden = page !== "overview";
    document.getElementById("devices-page").hidden = page !== "devices";
    document.getElementById("device-detail-page").hidden = page !== "device-detail";
    document.getElementById("firewall-page").hidden = page !== "firewall";
    document.getElementById("software-page").hidden = page !== "software";
    document.getElementById("network-map-page").hidden = page !== "network-map";
    document.getElementById("settings-page").hidden = page !== "settings";
    const navPage = page === "device-detail" ? "devices" : page;
    const activeHref = navPage === "devices" ? "#devices"
      : navPage === "firewall" ? "#firewall"
        : navPage === "software" ? "#software"
          : navPage === "network-map" ? "#network-map"
            : navPage === "settings" ? "#settings" : "#overview";
    const activeLink = document.querySelector(`.nav-link[data-page="${navPage}"][href="${activeHref}"]`);
    document.querySelectorAll(".nav-link[data-page]").forEach((item) => {
      item.classList.toggle("active", item === activeLink);
    });
    if (page === "network-map" && !networkMapLoaded) refreshNetworkMap();
    if (page === "settings") loadSettings();
    if (page === "device-detail") refreshDeviceDetail();
    if (!scroll) return;
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  function navigate(event) {
    const link = event.target.closest("[data-page]");
    if (!link) return;
    event.preventDefault();
    const href = link.getAttribute("href");
    selectedDeviceId = "";
    closeNotifications();
    activatePage(link.dataset.page);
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
    if (event.key === "Escape") {
      closeMobileNav();
      closeNotifications();
    }
  });
  function pageFromHash(href) {
    return href === "#devices" ? { page: "devices", hostId: "" }
      : href === "#firewall" ? { page: "firewall", hostId: "" }
        : href === "#software" ? { page: "software", hostId: "" }
          : href === "#network-map" ? { page: "network-map", hostId: "" }
            : href === "#settings" ? { page: "settings", hostId: "" }
              : (() => {
                const match = href.match(/^#device\/([A-Za-z0-9._-]{1,128})$/);
                return match ? { page: "device-detail", hostId: match[1] } : { page: "overview", hostId: "" };
              })();
  }

  function startDashboard() {
    sidebar.addEventListener("click", navigate);
    document.getElementById("notification-button").addEventListener("click", () => {
      const panel = document.getElementById("notification-panel");
      panel.hidden = !panel.hidden;
      document.getElementById("notification-button").setAttribute("aria-expanded", String(!panel.hidden));
    });
    document.getElementById("notification-list").addEventListener("click", (event) => {
      const item = event.target.closest(".notification-item");
      if (!item) return;
      selectedDeviceId = item.dataset.hostId;
      const href = `#device/${encodeURIComponent(selectedDeviceId)}`;
      closeNotifications();
      activatePage("device-detail");
      window.history.pushState(null, "", href);
    });
    document.addEventListener("click", (event) => {
      if (!event.target.closest(".notification-control")) closeNotifications();
    });
    elements.rows.addEventListener("click", (event) => {
      const ipToggle = event.target.closest(".ip-toggle");
      if (ipToggle) {
        const ipList = ipToggle.closest(".device-ip-list");
        const expanded = ipToggle.getAttribute("aria-expanded") !== "true";
        const deviceId = ipList.dataset.deviceId;
        if (expanded) expandedIpDevices.add(deviceId);
        else expandedIpDevices.delete(deviceId);
        const entries = ipList.querySelectorAll(".device-ip-entry");
        entries.forEach((entry, index) => {
          if (index < entries.length - 1) entry.hidden = !expanded;
        });
        ipToggle.setAttribute("aria-expanded", String(expanded));
        ipToggle.setAttribute("aria-label", `${expanded ? "Hide" : "Show"} ${entries.length - 1} additional IP address${entries.length === 2 ? "" : "es"}`);
        return;
      }
      const button = event.target.closest(".disk-toggle");
      if (button) {
        const diskMetrics = button.closest(".disk-metrics");
        const expanded = button.getAttribute("aria-expanded") !== "true";
        const deviceName = diskMetrics.dataset.deviceName;
        if (expanded) expandedDiskDevices.add(deviceName);
        else expandedDiskDevices.delete(deviceName);
        diskMetrics.querySelectorAll(".disk-metric").forEach((disk, index) => {
          if (index > 0) disk.hidden = !expanded;
        });
        button.setAttribute("aria-expanded", String(expanded));
        const additionalDiskCount = diskMetrics.querySelectorAll(".disk-metric").length - 1;
        button.setAttribute("aria-label", `${expanded ? "Hide" : "Show"} ${additionalDiskCount} additional disk${additionalDiskCount === 1 ? "" : "s"}`);
        return;
      }
      const link = event.target.closest(".device-link");
      if (!link) return;
      event.preventDefault();
      const route = pageFromHash(link.getAttribute("href"));
      selectedDeviceId = route.hostId;
      activatePage(route.page);
      window.history.pushState(null, "", link.getAttribute("href"));
    });
    window.addEventListener("popstate", () => {
      const route = pageFromHash(window.location.hash);
      selectedDeviceId = route.hostId;
      closeNotifications();
      activatePage(route.page, false);
      closeMobileNav();
    });
    const initialRoute = pageFromHash(window.location.hash);
    selectedDeviceId = initialRoute.hostId;
    activatePage(initialRoute.page, false);
    document.getElementById("device-detail-back").addEventListener("click", () => {
      selectedDeviceId = "";
      activatePage("devices");
      window.history.pushState(null, "", "#devices");
    });
    document.getElementById("device-history-range").addEventListener("change", refreshDeviceDetail);
    elements.search.addEventListener("input", render);
    document.getElementById("software-filter").addEventListener("input", () => {
      softwarePage = 1;
      renderSoftwareTable();
    });
    document.getElementById("software-status-filter").addEventListener("change", () => {
      softwarePage = 1;
      renderSoftwareTable();
    });
    document.getElementById("software-page-size").addEventListener("change", () => {
      softwarePage = 1;
      renderSoftwareTable();
    });
    document.querySelectorAll(".software-sort").forEach((button) => {
      button.addEventListener("click", () => {
        const key = button.dataset.sort;
        softwareSort = {
          key,
          direction: softwareSort.key === key && softwareSort.direction === "asc" ? "desc" : "asc"
        };
        softwarePage = 1;
        renderSoftwareTable();
      });
    });
    document.getElementById("software-page-previous").addEventListener("click", () => {
      softwarePage = Math.max(1, softwarePage - 1);
      renderSoftwareTable();
    });
    document.getElementById("software-page-next").addEventListener("click", () => {
      softwarePage += 1;
      renderSoftwareTable();
    });
    document.getElementById("refresh-button").addEventListener("click", () => refresh(true));
    document.getElementById("refresh-button-secondary").addEventListener("click", () => refresh(true));
    setInterval(() => {
      refresh();
      if (devices.length) render();
    }, REFRESH_MS);
    refresh();
  }

  document.getElementById("auth-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const payload = {
      action: "login",
      username: document.getElementById("auth-username").value.trim(),
      password: document.getElementById("auth-password").value
    };
    const button = document.getElementById("auth-submit");
    const errorElement = document.getElementById("auth-error");
    button.disabled = true;
    errorElement.hidden = true;
    try {
      const response = await fetch("/auth", {
        method: "POST",
        headers: { Accept: "application/json", "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      let data;
      try { data = await response.json(); } catch { data = {}; }
      if (!response.ok) throw new Error(data.error || `API responded with HTTP ${response.status}`);
      document.getElementById("auth-password").value = "";
      if (data.must_change_password) {
        showPasswordChangeScreen(data.username || payload.username);
      } else {
        showDashboard(data.username || payload.username);
      }
    } catch (error) {
      errorElement.textContent = error.message;
      errorElement.hidden = false;
    } finally {
      button.disabled = false;
    }
  });

  document.getElementById("required-password-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const currentPassword = document.getElementById("required-current-password").value;
    const newPassword = document.getElementById("required-new-password").value;
    const confirmPassword = document.getElementById("required-confirm-password").value;
    const errorElement = document.getElementById("required-password-error");
    const button = document.getElementById("required-password-submit");
    errorElement.hidden = true;
    if (newPassword !== confirmPassword) {
      errorElement.textContent = "The new passwords do not match.";
      errorElement.hidden = false;
      return;
    }
    button.disabled = true;
    try {
      await settingsAction({
        action: "change_password",
        current_password: currentPassword,
        new_password: newPassword
      });
      event.target.reset();
      showDashboard(pendingUsername);
      showToast("Temporary password changed.");
    } catch (error) {
      errorElement.textContent = error.message;
      errorElement.hidden = false;
    } finally {
      button.disabled = false;
    }
  });

  document.getElementById("logout-button").addEventListener("click", async () => {
    try {
      const response = await fetch("/auth", {
        method: "POST",
        headers: { Accept: "application/json", "Content-Type": "application/json" },
        body: JSON.stringify({ action: "logout" })
      });
      if (!response.ok) throw new Error(`API responded with HTTP ${response.status}`);
    } catch (error) {
      showToast(`Could not sign out cleanly: ${error.message}`, true);
    } finally {
      showAuthScreen();
    }
  });

  async function bootstrapAuth() {
    try {
      const response = await fetch("/auth", { headers: { Accept: "application/json" }, cache: "no-store" });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || `API responded with HTTP ${response.status}`);
      if (data.authenticated && data.must_change_password) {
        showPasswordChangeScreen(data.username);
      } else if (data.authenticated) {
        showDashboard(data.username);
      } else {
        showAuthScreen();
      }
    } catch (error) {
      showAuthScreen();
      const errorElement = document.getElementById("auth-error");
      errorElement.textContent = `Could not connect to authentication service: ${error.message}`;
      errorElement.hidden = false;
    }
  }
  bootstrapAuth();
})();
