<?php
declare(strict_types=1);

require_once __DIR__ . '/db.php';
require_once __DIR__ . '/network_map.php';
require_once __DIR__ . '/auth_session.php';
require_once __DIR__ . '/alerts.php';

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
    auth_require($db);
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
            $device['threshold_alerts'] = monitor_alerts_for_snapshot($db, $device);
            $devices[] = $device;
        }
        usort($devices, static fn(array $a, array $b): int => strcasecmp($a['hostname'], $b['hostname']));
        respond(['devices' => $devices, 'generated_at' => gmdate('Y-m-d\TH:i:s+00:00')]);
    }

    if ($endpoint === 'firewall') {
        $statement = $db->query(
            'SELECT host_id, hostname, platform, collected_at, active_decisions, alerts_total,
                    bouncers_total, decisions_json, ip_addresses_json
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
                'ip_addresses' => json_decode($row['ip_addresses_json'], true, 512, JSON_THROW_ON_ERROR),
            ];
        }, $statement->fetchAll());
        respond(['firewalls' => $firewalls, 'generated_at' => gmdate('Y-m-d\TH:i:s+00:00')]);
    }

    if ($endpoint === 'software') {
        $statement = $db->query(
            'SELECT s.host_id, s.hostname, s.platform, s.collected_at,
                    COALESCE(i.scan_status, \'unsupported\') AS software_scan_status,
                    COALESCE(i.software_json, \'[]\') AS software_json
             FROM snapshots s
             JOIN (
                 SELECT host_id, MAX(collected_at) AS collected_at
                 FROM snapshots GROUP BY host_id
             ) latest ON latest.host_id = s.host_id AND latest.collected_at = s.collected_at
             LEFT JOIN software_inventory i ON i.host_id = s.host_id
             ORDER BY s.hostname COLLATE NOCASE'
        );
        $devices = array_map(static fn(array $row): array => [
            'host_id' => $row['host_id'],
            'hostname' => $row['hostname'],
            'platform' => $row['platform'],
            'collected_at' => $row['collected_at'],
            'scan_status' => $row['software_scan_status'],
            'software' => json_decode($row['software_json'], true, 512, JSON_THROW_ON_ERROR),
        ], $statement->fetchAll());
        respond(['devices' => $devices, 'generated_at' => gmdate('Y-m-d\TH:i:s+00:00')]);
    }

    if ($endpoint === 'network-map') {
        respond(network_map_load($db));
    }

    if (preg_match('~^hosts/([A-Za-z0-9._-]{1,128})/alerts$~', $endpoint, $matches)) {
        $hostId = $matches[1];
        $latest = monitor_load_snapshots($db, $hostId, null, 1);
        if (!$latest) {
            respond(['error' => 'Gerät nicht gefunden.'], 404);
        }
        $thresholds = ['cpu_percent' => null, 'ram_percent' => null, 'disks' => []];
        $statement = $db->prepare(
            'SELECT metric_key, threshold FROM host_alert_thresholds WHERE host_id = ?'
        );
        $statement->execute([$hostId]);
        foreach ($statement->fetchAll() as $row) {
            $metricKey = (string)$row['metric_key'];
            if ($metricKey === 'cpu_percent' || $metricKey === 'ram_percent') {
                $thresholds[$metricKey] = (float)$row['threshold'];
            } elseif (str_starts_with($metricKey, 'disk:')) {
                $thresholds['disks'][substr($metricKey, 5)] = (float)$row['threshold'];
            }
        }
        respond([
            'host_id' => $hostId,
            'thresholds' => $thresholds,
            'alerts' => monitor_alerts_for_snapshot($db, $latest[0]),
        ]);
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
        respond(['error' => 'SQLite-Datenbank ist nicht beschreibbar. Prüfe MONITOR_DB und Schreibrechte für PHP-FPM.'], 500);
    }
    respond(['error' => 'SQLite-Datenbankfehler. Prüfe PHP-FPM-Fehlerlog, MONITOR_DB und Dateirechte.'], 500);
} catch (Throwable $error) {
    error_log('InfraWatch API: ' . $error->getMessage());
    respond(['error' => 'Interner Fehler der Monitoring-API.'], 500);
}
