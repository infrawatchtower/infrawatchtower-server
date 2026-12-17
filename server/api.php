<?php
declare(strict_types=1);

require_once __DIR__ . '/db.php';

function respond(array $data, int $status = 200): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    exit;
}

try {
    if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'GET') {
        header('Allow: GET');
        respond(['error' => 'Methode nicht erlaubt.'], 405);
    }

    $endpoint = trim((string)($_GET['endpoint'] ?? ''), '/');
    if ($endpoint === 'health') {
        monitor_db()->query('SELECT 1')->fetchColumn();
        respond(['status' => 'ok', 'database' => 'ok']);
    }

    $db = monitor_db();
    if ($endpoint === 'overview') {
        $hostIds = $db->query('SELECT host_id FROM snapshots GROUP BY host_id ORDER BY MIN(hostname)')
            ->fetchAll(PDO::FETCH_COLUMN);
        $devices = [];
        foreach ($hostIds as $hostId) {
            $recent = monitor_load_snapshots($db, (string)$hostId, null, 2);
            if (!$recent) {
                continue;
            }
            $device = $recent[0];
            if (count($recent) === 2) {
                $newer = new DateTimeImmutable($recent[0]['collected_at']);
                $older = new DateTimeImmutable($recent[1]['collected_at']);
                $elapsed = $newer->getTimestamp() - $older->getTimestamp();
                $sentDelta = $device['net_bytes_sent'] - $recent[1]['net_bytes_sent'];
                $receivedDelta = $device['net_bytes_recv'] - $recent[1]['net_bytes_recv'];
                if ($elapsed > 0 && $sentDelta >= 0 && $receivedDelta >= 0) {
                    $device['network_rate'] = [
                        'tx_bytes_per_second' => $sentDelta / $elapsed,
                        'rx_bytes_per_second' => $receivedDelta / $elapsed,
                    ];
                }
            }
            $devices[] = $device;
        }
        usort($devices, static fn(array $a, array $b): int => strcasecmp($a['hostname'], $b['hostname']));
        respond(['devices' => $devices, 'generated_at' => gmdate('Y-m-d\TH:i:s+00:00')]);
    }

    if ($endpoint === 'firewall') {
        $statement = $db->query(
            'SELECT host_id, hostname, platform, collected_at, active_decisions, alerts_total,
                    bouncers_total, decisions_json
             FROM firewall_snapshots
             WHERE (host_id, collected_at) IN (
                 SELECT host_id, MAX(collected_at) FROM firewall_snapshots GROUP BY host_id
             )
             ORDER BY hostname COLLATE NOCASE'
        );
        $firewalls = array_map(static function (array $row): array {
            $decisions = json_decode($row['decisions_json'], true, 512, JSON_THROW_ON_ERROR);
            return [
                'host_id' => $row['host_id'],
                'hostname' => $row['hostname'],
                'platform' => $row['platform'],
                'collected_at' => $row['collected_at'],
                'active_decisions' => (int)$row['active_decisions'],
                'alerts_total' => (int)$row['alerts_total'],
                'bouncers_total' => (int)$row['bouncers_total'],
                'decisions' => $decisions,
            ];
        }, $statement->fetchAll());
        respond(['firewalls' => $firewalls, 'generated_at' => gmdate('Y-m-d\TH:i:s+00:00')]);
    }

    if ($endpoint === 'network-map') {
        $mapPath = __DIR__ . '/network_map.json';
        $map = json_decode((string)file_get_contents($mapPath), true, 512, JSON_THROW_ON_ERROR);
        $nodeTypes = ['router', 'switch', 'gateway', 'vpn', 'server', 'firewall', 'client', 'nas'];
        if (!is_array($map) || !is_array($map['nodes'] ?? null) || !array_is_list($map['nodes'])
            || !is_array($map['links'] ?? null) || !array_is_list($map['links'])
            || count($map['nodes']) > 100 || count($map['links']) > 250) {
            respond(['error' => 'Ungültige Netzwerktopologie in server/network_map.json.'], 500);
        }

        $nodeIds = [];
        foreach ($map['nodes'] as $node) {
            if (!is_array($node) || !is_string($node['id'] ?? null)
                || !preg_match('/^[A-Za-z0-9._-]{1,64}$/D', $node['id'])
                || isset($nodeIds[$node['id']])
                || !is_string($node['label'] ?? null) || trim($node['label']) === ''
                || !in_array($node['type'] ?? null, $nodeTypes, true)
                || !is_numeric($node['x'] ?? null) || !is_numeric($node['y'] ?? null)
                || !is_finite((float)$node['x']) || !is_finite((float)$node['y'])
                || $node['x'] < 100 || $node['x'] > 900 || $node['y'] < 50 || $node['y'] > 550) {
                respond(['error' => 'Ungültiger Netzwerkknoten in server/network_map.json.'], 500);
            }
            $nodeIds[$node['id']] = true;
        }
        foreach ($map['links'] as $link) {
            if (!is_array($link) || !is_string($link['from'] ?? null) || !isset($nodeIds[$link['from']])
                || !is_string($link['to'] ?? null) || !isset($nodeIds[$link['to']])
                || (isset($link['label']) && !is_string($link['label']))) {
                respond(['error' => 'Ungültige Netzwerkverbindung in server/network_map.json.'], 500);
            }
        }
        respond(['nodes' => $map['nodes'], 'links' => $map['links']]);
    }

    if (preg_match('~^hosts/([A-Za-z0-9._-]{1,128})/history$~', $endpoint, $matches)) {
        $hoursRaw = $_GET['hours'] ?? '24';
        $hours = filter_var($hoursRaw, FILTER_VALIDATE_INT);
        if ($hours === false || $hours < 1 || $hours > 720) {
            respond(['error' => 'hours muss zwischen 1 und 720 liegen.'], 400);
        }

        $hostId = $matches[1];
        $exists = $db->prepare('SELECT 1 FROM snapshots WHERE host_id = ? LIMIT 1');
        $exists->execute([$hostId]);
        if (!$exists->fetchColumn()) {
            respond(['error' => 'Gerät nicht gefunden.'], 404);
        }

        $since = (new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->modify("-{$hours} hours")
            ->format('Y-m-d\TH:i:sP');
        $samples = monitor_load_snapshots($db, $hostId, $since);
        $samples = array_reverse($samples);
        respond(['host_id' => $hostId, 'hours' => $hours, 'samples' => $samples]);
    }

    respond(['error' => 'Endpunkt nicht gefunden.'], 404);
} catch (PDOException $error) {
    error_log('InfraWatch API: ' . $error->getMessage());
    $message = strtolower($error->getMessage());
    if (str_contains($message, 'could not find driver')) {
        respond(['error' => 'PHP-Erweiterung PDO_SQLITE fehlt. Installiere php-sqlite3 für dieselbe PHP-Version wie PHP-FPM und starte PHP-FPM neu.'], 500);
    }
    if (str_contains($message, 'unable to open database file') || str_contains($message, 'attempt to write a readonly database')) {
        respond(['error' => 'SQLite-Datenbank ist nicht beschreibbar. Prüfe MONITOR_DB sowie Schreib- und Gruppenrechte für PHP-FPM und den Importer.'], 500);
    }
    respond(['error' => 'SQLite-Datenbankfehler. Prüfe PHP-FPM-Fehlerlog, MONITOR_DB und Dateirechte.'], 500);
} catch (Throwable $error) {
    error_log('InfraWatch API: ' . $error->getMessage());
    respond(['error' => 'Interner Fehler der Monitoring-API.'], 500);
}
