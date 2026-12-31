<?php
declare(strict_types=1);

function monitor_db(): PDO
{
    static $db = null;
    if ($db instanceof PDO) {
        return $db;
    }

    $path = getenv('MONITOR_DB') ?: __DIR__ . '/monitor.db';
    $directory = dirname($path);
    if (!is_dir($directory) && !mkdir($directory, 0770, true) && !is_dir($directory)) {
        throw new RuntimeException("Datenbankverzeichnis kann nicht angelegt werden: {$directory}");
    }

    $db = new PDO('sqlite:' . $path, null, null, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]);
    $db->exec('PRAGMA foreign_keys = ON');
    $db->exec('PRAGMA busy_timeout = 5000');
    $db->exec(
        'CREATE TABLE IF NOT EXISTS snapshots (
            id INTEGER PRIMARY KEY,
            host_id TEXT NOT NULL,
            hostname TEXT NOT NULL,
            platform TEXT NOT NULL,
            collected_at TEXT NOT NULL,
            cpu_percent REAL NOT NULL,
            ram_total INTEGER NOT NULL,
            ram_used INTEGER NOT NULL,
            ram_percent REAL NOT NULL,
            net_bytes_sent INTEGER NOT NULL,
            net_bytes_recv INTEGER NOT NULL,
            docker_available INTEGER NOT NULL,
            ip_addresses_json TEXT NOT NULL DEFAULT \'[]\',
            UNIQUE(host_id, collected_at)
        );
        CREATE INDEX IF NOT EXISTS idx_snapshots_host_time
            ON snapshots(host_id, collected_at DESC);
        CREATE TABLE IF NOT EXISTS disks (
            snapshot_id INTEGER NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
            mountpoint TEXT NOT NULL,
            total INTEGER NOT NULL,
            used INTEGER NOT NULL,
            free INTEGER NOT NULL,
            percent REAL NOT NULL,
            PRIMARY KEY(snapshot_id, mountpoint)
        );
        CREATE TABLE IF NOT EXISTS containers (
            snapshot_id INTEGER NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
            container_id TEXT NOT NULL,
            name TEXT NOT NULL,
            image TEXT NOT NULL,
            state TEXT NOT NULL,
            status TEXT NOT NULL,
            PRIMARY KEY(snapshot_id, container_id)
        );
        CREATE TABLE IF NOT EXISTS firewall_snapshots (
            id INTEGER PRIMARY KEY,
            host_id TEXT NOT NULL,
            hostname TEXT NOT NULL,
            platform TEXT NOT NULL,
            collected_at TEXT NOT NULL,
            active_decisions INTEGER NOT NULL,
            alerts_total INTEGER NOT NULL,
            bouncers_total INTEGER NOT NULL,
            decisions_json TEXT NOT NULL,
            ip_addresses_json TEXT NOT NULL DEFAULT \'[]\',
            UNIQUE(host_id, collected_at)
        );
        CREATE INDEX IF NOT EXISTS idx_firewall_snapshots_host_time
            ON firewall_snapshots(host_id, collected_at DESC);
        CREATE TABLE IF NOT EXISTS imported_files (
            filename TEXT PRIMARY KEY,
            sha256 TEXT NOT NULL,
            imported_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS network_map (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            map_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS software_inventory (
            host_id TEXT PRIMARY KEY,
            hostname TEXT NOT NULL,
            platform TEXT NOT NULL,
            collected_at TEXT NOT NULL,
            scan_status TEXT NOT NULL,
            software_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS auth_settings (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            username TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            auth_version INTEGER NOT NULL DEFAULT 1,
            must_change_password INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS collector_keys (
            id INTEGER PRIMARY KEY,
            host_id TEXT NOT NULL,
            token_hash TEXT NOT NULL,
            created_at TEXT NOT NULL,
            last_used_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_collector_keys_host
            ON collector_keys(host_id);
        CREATE TABLE IF NOT EXISTS geo_settings (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
            mode TEXT NOT NULL CHECK (mode IN (\'allowlist\', \'blocklist\')),
            countries_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS host_alert_thresholds (
            host_id TEXT NOT NULL,
            metric_key TEXT NOT NULL,
            threshold REAL NOT NULL CHECK (threshold >= 1 AND threshold <= 100),
            PRIMARY KEY (host_id, metric_key)
        );
        CREATE TABLE IF NOT EXISTS host_alert_states (
            host_id TEXT NOT NULL,
            metric_key TEXT NOT NULL,
            is_active INTEGER NOT NULL CHECK (is_active IN (0, 1)),
            last_value REAL NOT NULL,
            updated_at TEXT NOT NULL,
            PRIMARY KEY (host_id, metric_key)
        );
        CREATE TABLE IF NOT EXISTS webhook_settings (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            webhook_url TEXT NOT NULL DEFAULT \'\'
        );
        INSERT OR IGNORE INTO geo_settings (id, mode, countries_json)
            VALUES (1, \'allowlist\', \'["DE","CH"]\');
        INSERT OR IGNORE INTO webhook_settings (id, webhook_url) VALUES (1, \'\');'
    );

    $snapshotColumns = $db->query('PRAGMA table_info(snapshots)')->fetchAll(PDO::FETCH_COLUMN, 1);
    if (!in_array('ip_addresses_json', $snapshotColumns, true)) {
        $db->exec('BEGIN IMMEDIATE');
        try {
            $snapshotColumns = $db->query('PRAGMA table_info(snapshots)')->fetchAll(PDO::FETCH_COLUMN, 1);
            if (!in_array('ip_addresses_json', $snapshotColumns, true)) {
                $db->exec(
                    'ALTER TABLE snapshots
                     ADD COLUMN ip_addresses_json TEXT NOT NULL DEFAULT \'[]\''
                );
            }
            $db->exec('COMMIT');
        } catch (Throwable $error) {
            $db->exec('ROLLBACK');
            throw $error;
        }
    }

    $firewallColumns = $db->query('PRAGMA table_info(firewall_snapshots)')->fetchAll(PDO::FETCH_COLUMN, 1);
    if (!in_array('ip_addresses_json', $firewallColumns, true)) {
        $db->exec('BEGIN IMMEDIATE');
        try {
            $firewallColumns = $db->query('PRAGMA table_info(firewall_snapshots)')->fetchAll(PDO::FETCH_COLUMN, 1);
            if (!in_array('ip_addresses_json', $firewallColumns, true)) {
                $db->exec(
                    'ALTER TABLE firewall_snapshots
                     ADD COLUMN ip_addresses_json TEXT NOT NULL DEFAULT \'[]\''
                );
            }
            $db->exec('COMMIT');
        } catch (Throwable $error) {
            $db->exec('ROLLBACK');
            throw $error;
        }
    }

    $geoColumns = $db->query('PRAGMA table_info(geo_settings)')->fetchAll(PDO::FETCH_COLUMN, 1);
    if (!in_array('enabled', $geoColumns, true)) {
        $db->exec('BEGIN IMMEDIATE');
        try {
            $geoColumns = $db->query('PRAGMA table_info(geo_settings)')->fetchAll(PDO::FETCH_COLUMN, 1);
            if (!in_array('enabled', $geoColumns, true)) {
                $db->exec(
                    'ALTER TABLE geo_settings
                     ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1))'
                );
            }
            $db->exec('COMMIT');
        } catch (Throwable $error) {
            $db->exec('ROLLBACK');
            throw $error;
        }
    }

    $authColumns = $db->query('PRAGMA table_info(auth_settings)')->fetchAll(PDO::FETCH_COLUMN, 1);
    $hasInitialAccount = (bool)$db->query('SELECT 1 FROM auth_settings WHERE id = 1')->fetchColumn();
    $createdInitialAccount = false;
    $initialPassword = null;
    if (!in_array('must_change_password', $authColumns, true) || !$hasInitialAccount) {
        $db->exec('BEGIN IMMEDIATE');
        try {
            $authColumns = $db->query('PRAGMA table_info(auth_settings)')->fetchAll(PDO::FETCH_COLUMN, 1);
            if (!in_array('must_change_password', $authColumns, true)) {
                $db->exec(
                    'ALTER TABLE auth_settings
                     ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0'
                );
            }

            $hasInitialAccount = (bool)$db->query('SELECT 1 FROM auth_settings WHERE id = 1')->fetchColumn();
            if (!$hasInitialAccount) {
                $initialPassword = bin2hex(random_bytes(24));
                $initialAccount = $db->prepare(
                    'INSERT OR IGNORE INTO auth_settings
                     (id, username, password_hash, auth_version, must_change_password)
                     VALUES (1, \'admin\', ?, 1, 1)'
                );
                $initialAccount->execute([password_hash($initialPassword, PASSWORD_DEFAULT)]);
                $createdInitialAccount = $initialAccount->rowCount() === 1;
            }
            $db->exec('COMMIT');
        } catch (Throwable $error) {
            $db->exec('ROLLBACK');
            throw $error;
        }
    }

    if ($createdInitialAccount) {
        error_log(
            'InfraWatchtower initial admin credentials: username=admin password='
            . $initialPassword
            . ' (change this password after first login)'
        );
    }

    $mapPath = __DIR__ . '/network_map.json';
    $mapJson = is_file($mapPath) ? file_get_contents($mapPath) : '{"nodes":[],"links":[]}';
    if ($mapJson === false) {
        throw new RuntimeException("Network map cannot be read: {$mapPath}");
    }
    $mapInsert = $db->prepare(
        'INSERT OR IGNORE INTO network_map (id, map_json, updated_at) VALUES (1, ?, ?)'
    );
    $mapInsert->execute([$mapJson, gmdate('Y-m-d\TH:i:s+00:00')]);

    return $db;
}

function monitor_load_snapshots(PDO $db, string $hostId, ?string $since = null, ?int $limit = null): array
{
    $sql = 'SELECT * FROM snapshots WHERE host_id = :host_id';
    $params = [':host_id' => $hostId];
    if ($since !== null) {
        $sql .= ' AND collected_at >= :since';
        $params[':since'] = $since;
    }
    $sql .= ' ORDER BY collected_at DESC';
    if ($limit !== null) {
        $sql .= ' LIMIT :limit';
    }

    $statement = $db->prepare($sql);
    foreach ($params as $key => $value) {
        $statement->bindValue($key, $value, PDO::PARAM_STR);
    }
    if ($limit !== null) {
        $statement->bindValue(':limit', $limit, PDO::PARAM_INT);
    }
    $statement->execute();

    $disks = $db->prepare(
        'SELECT mountpoint, total, used, free, percent FROM disks WHERE snapshot_id = ? ORDER BY mountpoint'
    );
    $containers = $db->prepare(
        'SELECT container_id, name, image, state, status FROM containers WHERE snapshot_id = ? ORDER BY name'
    );
    $result = [];
    foreach ($statement->fetchAll() as $row) {
        $disks->execute([(int)$row['id']]);
        $containers->execute([(int)$row['id']]);
        $diskRows = $disks->fetchAll();
        $containerRows = $containers->fetchAll();
        $running = count(array_filter(
            $containerRows,
            static fn(array $container): bool => strtolower($container['state']) === 'running'
        ));

        $result[] = [
            'host_id' => $row['host_id'],
            'hostname' => $row['hostname'],
            'platform' => $row['platform'],
            'collected_at' => $row['collected_at'],
            'cpu_percent' => (float)$row['cpu_percent'],
            'ram_total' => (int)$row['ram_total'],
            'ram_used' => (int)$row['ram_used'],
            'ram_percent' => (float)$row['ram_percent'],
            'net_bytes_sent' => (int)$row['net_bytes_sent'],
            'net_bytes_recv' => (int)$row['net_bytes_recv'],
            'ip_addresses' => json_decode($row['ip_addresses_json'], true, 512, JSON_THROW_ON_ERROR),
            'docker_available' => (bool)$row['docker_available'],
            'containers_running' => $running,
            'containers_stopped' => count($containerRows) - $running,
            'disks' => array_map(static function (array $disk): array {
                $disk['total'] = (int)$disk['total'];
                $disk['used'] = (int)$disk['used'];
                $disk['free'] = (int)$disk['free'];
                $disk['percent'] = (float)$disk['percent'];
                return $disk;
            }, $diskRows),
            'containers' => $containerRows,
        ];
    }

    return $result;
}
