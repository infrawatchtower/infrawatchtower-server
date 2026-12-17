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
            UNIQUE(host_id, collected_at)
        );
        CREATE INDEX IF NOT EXISTS idx_firewall_snapshots_host_time
            ON firewall_snapshots(host_id, collected_at DESC);
        CREATE TABLE IF NOT EXISTS imported_files (
            filename TEXT PRIMARY KEY,
            sha256 TEXT NOT NULL,
            imported_at TEXT NOT NULL
        );'
    );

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
