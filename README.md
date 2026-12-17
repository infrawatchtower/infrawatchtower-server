# InfraWatchtower Server

[![Release](https://img.shields.io/badge/Download-latest-green)](https://github.com/infrawatchtower-/infrawatchtower-server/pkgs/container/infrawatchtower-server/)
[![License](https://img.shields.io/badge/Licence-MIT-yellow)](LICENSE)

![Screenshot](docs/dashboard.png)
![Screenshot](docs/firewall.png)

Monitoring for Linux/Windows VMs, Synology NAS, and CrowdSec firewalls. Devices track CPU, RAM, disk usage, cumulative network counters, and—optionally—Docker containers; a separate CrowdSec collector gathers decisions, alerts, and bouncer activity. The JSON-formatted metrics are transmitted via SFTP, stored centrally in an SQLite database, and displayed through a static HTML/JavaScript dashboard.

## System Architecture

![infrawatchtower system architecture with data flows, Docker containers, dependencies, ports, and database paths](docs/system-architecture.svg)

## Docker Compose configuration

```yaml
services:
  infrawatchtower-web:
    image: ghcr.io/infrawatchtower/infrawatchtower-server:latest
    container_name: infrawatchtower-web
    restart: unless-stopped
    ports:
      - "8080:80"
    environment:
      MONITOR_DB: /var/lib/infrawatchtower/monitor.db
    volumes:
      - infrawatchtower-data:/var/lib/infrawatchtower
    healthcheck:
      test: ["CMD", "curl", "--fail", "--silent", "http://127.0.0.1/api.php?endpoint=health"]
      interval: 30s
      timeout: 5s
      start_period: 10s
      retries: 3

  infrawatchtower-importer:
    image: ghcr.io/infrawatchtower-/infrawatchtower-server:latest
    container_name: infrawatchtower-importer
    restart: unless-stopped
    entrypoint: ["/usr/local/bin/import-loop"]
    user: www-data
    environment:
      MONITOR_DB: /var/lib/infrawatchtower/monitor.db
      SFTP_HOST: "" # SFTP hostname or IP address
      SFTP_PORT: 22
      SFTP_USERNAME: "" # SFTP username
      SFTP_PASSWORD: "" # SFTP password
      SFTP_REMOTE_DIR: /monitor
      IMPORT_INTERVAL_SECONDS: 3600 # Import interval in seconds (1 hour)
    volumes:
      - infrawatchtower-data:/var/lib/infrawatchtower
    depends_on:
      infrawatchtower-web:
        condition: service_healthy

volumes:
  infrawatchtower-data:
```

The dashboard can then be accessed at `http://<docker-host>:8080`. The import interval is defined in `docker/compose.yaml` under `IMPORT_INTERVAL_SECONDS` (set to one hour by default). The initial import begins as soon as the container starts. You can check the status and import logs using `docker compose ps` and `docker compose logs -f infrawatchtower-importer infrawatchtower-web`.

## Configuring the Network Map

The network map displays manually maintained connections; it does not represent automatically detected network flows. Edit the file `/opt/infrawatchtower/server/network_map.json` on the web server. Nodes are defined by a unique ID, a display name, a type, and their position within the diagram (`x`: 100 to 900, `y`: 50 to 550). Connections reference two node IDs; an optional label can be added to each connection. The file initially contains empty lists and does not need to be imported into SQLite. Since the API is unauthenticated, include only information that is appropriate for all website visitors to see.

Example structure (replace the nodes and connections with your own topology):

```json
{
  "nodes": [
    {"id": "router", "label": "Router", "type": "router", "x": 500, "y": 100},
    {"id": "fw", "label": "Firewall", "type": "firewall", "x": 500, "y": 250},
    {"id": "switch", "label": "Switch", "type": "switch", "x": 500, "y": 400},
    {"id": "server1", "label": "Server 1", "type": "server", "x": 250, "y": 520},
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

Supported types: `router`, `switch`, `gateway`, `vpn`, `server`, `firewall`, `client`, `nas`. A maximum of 100 nodes and 250 connections is supported. The map is loaded via `GET /api.php?endpoint=network-map`. When deploying, ensure that `server/network_map.json` is also copied to the web server. On small screens, the diagram can be scrolled horizontally.

## Safety and Operation

- Set up a dedicated SFTP account with access restricted solely to the upload directory.
- SFTP host key verification is disabled. This means an active third party could intercept the connection and read or manipulate access credentials or measurement data; use only within a trusted network.
- The API lacks authentication; restrict Nginx access to an internal network or configure access controls.
- Store the SQLite file and backups on persistent storage that is writable by both PHP-FPM and the importer.
- Errors encountered during import or deletion are logged in the systemd journal. Files that are unreadable or invalid are skipped and remain on the SFTP server for further inspection.

## Disclaimer

This software is provided "AS IS", without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose, and noninfringement.
The authors and copyright holders shall not be held liable for any claim, damages, or other liability arising from the use of, inability to use, modification, or distribution of this software.
This software is provided for general use. Users are solely responsible for ensuring that their use of the software complies with all applicable laws, regulations, and third-party terms of service.
The authors make no guarantees regarding the accuracy, reliability, security, availability, or suitability of the software for any particular purpose.
By using this software, you acknowledge and agree that you do so entirely at your own risk.