# InfraWatchtower Server

![Screenshot](docs/dashboard.png)
![Screenshot](docs/firewall.png)

Monitoring for Linux/Windows VMs, Synology NAS, and CrowdSec firewalls. Devices track CPU, RAM, disk usage, cumulative network counters, installed application packages, IP addresses, and—optionally—Docker containers; a separate CrowdSec collector gathers decisions, alerts, and bouncer activity. The collector sends JSON snapshots directly to this server over HTTPS. The server validates and stores metrics and the latest software inventory in SQLite, then displays them through a static HTML/JavaScript dashboard.

## Docker Compose configuration

```yaml
services:
  infrawatchtower-server:
    image: ghcr.io/infrawatchtower/infrawatchtower-server:latest
    container_name: infrawatchtower-server
    restart: unless-stopped
    # Keep HTTP private; terminate HTTPS at your reverse proxy.
    ports:
      - "127.0.0.1:8080:80"
    environment:
      MONITOR_DB: /var/lib/infrawatchtower/monitor.db
      GEOFENCE_COUNTRY_HEADER: HTTP_X_COUNTRY_CODE
    volumes:
      - infrawatchtower-data:/var/lib/infrawatchtower
    healthcheck:
      test: ["CMD", "curl", "--fail", "--silent", "http://127.0.0.1/api.php?endpoint=health"]
      interval: 30s
      timeout: 5s
      start_period: 10s
      retries: 3

volumes:
  infrawatchtower-data:
```

The server container serves the dashboard and upload endpoint; no SFTP server or importer container is needed. Put it behind a reverse proxy that provides HTTPS and forwards requests to `127.0.0.1:8080`. Do not expose this HTTP port directly to the internet.

### First start and website access

On first start with a new database, the server creates the `admin` account with a random temporary password and writes the credentials to its log stream once. Retrieve them with:

```sh
docker compose logs infrawatchtower-server
```

Find the `InfraWatchtower initial admin credentials` entry, sign in with username `admin` and the logged password, then set a new password when prompted. New passwords must be 12-72 bytes. The initial password is never logged again after the account has been created. Restrict access to Docker logs because they contain this one-time credential. Existing databases and administrator accounts are left unchanged.

Website sessions use Secure, HttpOnly, SameSite=Strict cookies and expire after eight hours of inactivity. Dashboard data, software inventory, map reads/saves, and Settings require sign-in; the container health endpoint remains public.

### Collector access keys

Sign in and open **Settings** to create a key for the collector's exact `HOST_ID`. The plaintext key is shown once; only a password hash is stored by the server. Configure it as the collector's `UPLOAD_TOKEN`, together with `SERVER_URL` and `HOST_ID`. Multiple keys can be created for one host to support rotation; revoke the old key after the collector has moved to the new one. Revocation takes effect immediately.

The upload endpoint is `POST /ingest`, accepts `application/json` up to 2 MiB, and returns `201` for a new snapshot or `200` for a duplicate. Collector tokens are bound to their submitted host ID. The collector accepts only HTTPS URLs and uses normal certificate verification.

### Upload geo fence and country policy

The upload geo fence is enabled by default and allows uploads only from Germany (`DE`) and Switzerland (`CH`). In **Settings**, the administrator can choose either an allowlist (accept only selected countries) or a blocklist (reject selected countries and allow the rest), or disable the server-side country check. When disabled, the server does not inspect a country header; collector access keys remain required. This is useful when a trusted upstream proxy, such as Cloudflare or Pangolin, enforces the country policy itself. The enabled state and selected countries are stored in the persistent SQLite database.

The default is `GEOFENCE_COUNTRY_HEADER=HTTP_X_COUNTRY_CODE`, corresponding to the `X-Country-Code` request header. If using Cloudflare, set it to `HTTP_CF_IPCOUNTRY` instead.

When the server-side geo fence is enabled, the public reverse proxy must determine the country from the client IP and **overwrite**, not pass through, the selected header. Configure the proxy to forward that trusted header unchanged to the server. Keep the server's published HTTP port bound to localhost (or otherwise firewall it to the proxy); if clients can reach the app directly or supply the trusted header themselves, they can spoof the geo fence. Health checks and website requests are not geo-fenced.

### Network map editor

The browser editor supports adding and renaming devices, linking map nodes to reporting collectors, dragging them on the canvas, connecting or deleting devices, editing connection labels, and saving the map. Linked nodes display IP addresses reported by their collector. Map reads and saves use the signed-in website session; there is no separate map-editor token.

## Configuring the Network Map

The map displays manually maintained connections; it does not represent automatically detected network flows. Edit it from the Network Map page in the browser. The saved topology is stored in the persistent SQLite volume. If `server/network_map.json` exists on first startup, it is used to initialize the map; subsequent edits are stored in SQLite. Nodes have a unique ID, display name, type, and position. Connections reference two node IDs and can have an optional label.

Example structure (replace the nodes and connections with your own topology):

```json
{
  "nodes": [
    {"id": "router", "label": "Router", "type": "router", "x": 500, "y": 100},
    {"id": "fw", "label": "Firewall", "type": "firewall", "x": 500, "y": 250},
    {"id": "switch", "label": "Switch", "type": "switch", "x": 500, "y": 400},
    {"id": "server1", "label": "Server 1", "type": "server", "host_id": "prod-web-01", "x": 250, "y": 520},
    {"id": "client1", "label": "Client 1", "type": "client", "x": 750, "y": 520}
  ],
  "links": [
    {"from": "router", "to": "fw"},
    {"from": "fw", "to": "switch", "label": "LAN"},
    {"from": "switch", "to": "server1"},
    {"from": "switch", "to": "client1"}
  ]
}
```

Supported types: `router`, `switch`, `gateway`, `vpn`, `server`, `firewall`, `client`, `nas`, `access_point`, `modem`, `load_balancer`, `printer`, `iot`, `cloud`, `web_server`, `ftp_server`, and `reverse_proxy`. `host_id` is optional; when set to a collector host ID, the node displays that host's latest reported IP addresses. Collectors report non-loopback, non-link-local IPv4 and IPv6 addresses. The map and reported addresses are stored in the shared SQLite database, so all authenticated sessions see the same saved topology and current IPs. A maximum of 100 nodes and 250 connections is supported. The map is read via `GET /api.php?endpoint=network-map`; browser saves use authenticated `POST /network-map`. On small screens, the diagram can be scrolled horizontally.

The Software table supports filtering across the full inventory, sorting by each column, and pagination (10, 25, 50, or all rows). The Software navigation count shows the number of applications with updates available. The overview highlights stale/offline devices, available software updates, and active CrowdSec decisions, and lists current device/metric alerts and available software updates in tables.

### Device details and metric alerts

Select a device name in the Devices table to open its compact live sensor table, recent CPU/memory/disk and network-throughput history, and reported containers. The device list shows the last reported IP address by default; use its arrow to show the other addresses. Long disk mountpoints are truncated in the table while remaining available as full labels. Configure CPU, memory, and per-mountpoint disk thresholds from that device page. A limit is active when a reported value is greater than or equal to it; the Overview and Devices page show active threshold alerts.

The top-bar notification bell shows the current active metric alerts. Select an alert to open its device overview.

An optional HTTPS webhook can be configured from **Settings**. It receives JSON `threshold_exceeded` and `threshold_cleared` events when a device crosses a configured limit or returns below it, and can be tested from Settings. The payload includes the host ID/name, metric key and label, current percentage, threshold, and UTC timestamp. Delivery is attempted on state changes; failures are logged by the server and do not interrupt collector ingestion. Webhook URLs must use HTTPS on port 443 and resolve only to public IPv4 addresses.

## Safety and Operation

- Protect the upload endpoint with HTTPS at the public reverse proxy. The server's built-in Nginx listens on HTTP for internal proxying; it does not itself configure TLS.
- Limit request rates at the public reverse proxy, especially for `/auth`, and keep the server's HTTP port private. The upload endpoint enforces JSON content type and a 2 MiB body limit; the map editor endpoint enforces a 128 KiB body limit.
- Restrict access to container logs during first startup; the one-time administrator password is logged there. Back up the persistent volume because it contains the administrator password hash, collector-key hashes, and monitoring data.
- Store the SQLite file and backups on persistent storage writable by PHP-FPM.
- Check service health and logs with `docker compose ps` and `docker compose logs -f infrawatchtower-server`.

## Disclaimer

This software is provided "AS IS", without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose, and noninfringement.
The authors and copyright holders shall not be held liable for any claim, damages, or other liability arising from the use of, inability to use, modification, or distribution of this software.
This software is provided for general use. Users are solely responsible for ensuring that their use of the software complies with all applicable laws, regulations, and third-party terms of service.
The authors make no guarantees regarding the accuracy, reliability, security, availability, or suitability of the software for any particular purpose.
By using this software, you acknowledge and agree that you do so entirely at your own risk.
