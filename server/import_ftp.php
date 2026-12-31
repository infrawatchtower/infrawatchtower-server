<?php
declare(strict_types=1);

require_once __DIR__ . '/db.php';
require_once __DIR__ . '/alerts.php';

const MAX_FILE_SIZE = 2097152;
const HOST_ID_PATTERN = '/^[A-Za-z0-9._-]{1,128}$/';
define('SFTP_HOST', getenv('SFTP_HOST') ?: '');
define('SFTP_PORT', (int)(getenv('SFTP_PORT') ?: '22'));
define('SFTP_USERNAME', getenv('SFTP_USERNAME') ?: '');
define('SFTP_PASSWORD', getenv('SFTP_PASSWORD') ?: '');
define('SFTP_REMOTE_DIR', getenv('SFTP_REMOTE_DIR') ?: '/monitor');

function non_negative_number(mixed $value, string $field): int|float
{
    if (!is_int($value) && !is_float($value)) {
        throw new RuntimeException("{$field} must be a non-negative number.");
    }
    if (!is_finite((float)$value) || $value < 0) {
        throw new RuntimeException("{$field} must be a non-negative number.");
    }
    return $value;
}

function is_crowdsec_payload(array $payload, string $filename = ''): bool
{
    if (isset($payload['collector_type']) && $payload['collector_type'] !== 'crowdsec') {
        return false;
    }
    return ($payload['collector_type'] ?? null) === 'crowdsec'
        || str_starts_with($filename, 'crowdsec-')
        || (
            array_key_exists('active_decisions', $payload)
            && array_key_exists('alerts_total', $payload)
            && array_key_exists('bouncers_total', $payload)
            && array_key_exists('decisions', $payload)
        );
}

function validate_payload(mixed $payload): string
{
    if (!is_array($payload) || ($payload['schema_version'] ?? null) !== 1) {
        throw new RuntimeException('Unknown or invalid JSON version.');
    }
    $isCrowdSec = is_crowdsec_payload($payload);
    if (isset($payload['collector_type']) && !$isCrowdSec) {
        throw new RuntimeException('Unknown collector type.');
    }
    if (!isset($payload['host_id']) || !is_string($payload['host_id'])
        || !preg_match(HOST_ID_PATTERN, $payload['host_id'])) {
        throw new RuntimeException('Invalid host_id.');
    }
    foreach (['hostname', 'platform'] as $field) {
        if (!isset($payload[$field]) || !is_string($payload[$field]) || trim($payload[$field]) === '') {
            throw new RuntimeException("{$field} is missing or invalid.");
        }
    }
    $ipAddresses = $payload['ip_addresses'] ?? [];
    if (!is_array($ipAddresses) || !array_is_list($ipAddresses) || count($ipAddresses) > 32) {
        throw new RuntimeException('ip_addresses must be a list with at most 32 entries.');
    }
    foreach ($ipAddresses as $address) {
        if (!is_string($address) || strlen($address) > 45
            || filter_var($address, FILTER_VALIDATE_IP) === false) {
            throw new RuntimeException('Invalid IP address.');
        }
    }
    $date = $payload['collected_at'] ?? null;
    if (!is_string($date) || !preg_match('/(?:Z|[+-]\d{2}:\d{2})$/', $date)) {
        throw new RuntimeException('collected_at is missing or has no timezone.');
    }
    try {
        $collectedAt = (new DateTimeImmutable($date))->setTimezone(new DateTimeZone('UTC'));
    } catch (Throwable $error) {
        throw new RuntimeException('collected_at is not a valid timestamp.', 0, $error);
    }

    if ($isCrowdSec) {
        foreach (['active_decisions', 'alerts_total', 'bouncers_total'] as $field) {
            $value = non_negative_number($payload[$field] ?? null, $field);
            if (!is_int($value)) {
                throw new RuntimeException("{$field} must be an integer.");
            }
        }
        if (!is_array($payload['decisions'] ?? null) || !array_is_list($payload['decisions'])
            || count($payload['decisions']) > 20) {
            throw new RuntimeException('decisions must be a list with at most 20 entries.');
        }
        foreach ($payload['decisions'] as $decision) {
            if (!is_array($decision)) {
                throw new RuntimeException('Invalid CrowdSec decision entry.');
            }
            foreach (['scenario', 'scope', 'duration'] as $field) {
                if (!is_string($decision[$field] ?? null)) {
                    throw new RuntimeException('Invalid CrowdSec decision entry.');
                }
            }
        }
        return $collectedAt->format('Y-m-d\TH:i:s+00:00');
    }

    foreach (['cpu_percent', 'ram_total', 'ram_used', 'ram_percent', 'net_bytes_sent', 'net_bytes_recv'] as $field) {
        non_negative_number($payload[$field] ?? null, $field);
    }
    if ($payload['cpu_percent'] > 100 || $payload['ram_percent'] > 100) {
        throw new RuntimeException('CPU and RAM percentage values must not exceed 100.');
    }
    if (!is_array($payload['disks'] ?? null) || !array_is_list($payload['disks'])
        || !is_array($payload['containers'] ?? null) || !array_is_list($payload['containers'])) {
        throw new RuntimeException('disks and containers must be lists.');
    }
    if (!is_bool($payload['docker_available'] ?? null)) {
        throw new RuntimeException('docker_available must be a boolean.');
    }
    $softwareStatus = $payload['software_scan_status'] ?? 'unsupported';
    if (!in_array($softwareStatus, ['checked', 'unknown', 'unsupported', 'unavailable'], true)) {
        throw new RuntimeException('software_scan_status is invalid.');
    }
    $software = $payload['software'] ?? [];
    if (!is_array($software) || !array_is_list($software) || count($software) > 500) {
        throw new RuntimeException('software must be a list with at most 500 entries.');
    }
    foreach ($software as $package) {
        if (!is_array($package)
            || !is_string($package['name'] ?? null)
            || strlen($package['name']) > 255
            || trim($package['name']) === ''
            || !is_string($package['version'] ?? null)
            || strlen($package['version']) > 255
            || trim($package['version']) === ''
            || !(is_string($package['latest_version'] ?? null) || ($package['latest_version'] ?? null) === null)
            || (is_string($package['latest_version'] ?? null) && strlen($package['latest_version']) > 255)
            || !in_array($package['update_status'] ?? null, ['available', 'up_to_date', 'unknown'], true)) {
            throw new RuntimeException('Invalid software inventory entry.');
        }
        if (($package['update_status'] === 'available') !== is_string($package['latest_version'])) {
            throw new RuntimeException('Software update status and latest_version do not match.');
        }
    }

    return $collectedAt->format('Y-m-d\TH:i:s+00:00');
}

function import_snapshot(PDO $db, string $filename, string $raw): bool
{
    if (strlen($raw) > MAX_FILE_SIZE) {
        throw new RuntimeException('File exceeds the 2 MiB limit.');
    }
    $payload = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
    if (is_array($payload) && is_crowdsec_payload($payload, $filename)) {
        $payload['collector_type'] = 'crowdsec';
    }
    $collectedAt = validate_payload($payload);
    $alertEvents = [];
    $db->beginTransaction();
    try {
        $existingFile = $db->prepare('SELECT sha256 FROM imported_files WHERE filename = ?');
        $existingFile->execute([$filename]);
        $existingHash = $existingFile->fetchColumn();
        if ($existingHash !== false) {
            if (!hash_equals((string)$existingHash, hash('sha256', $raw))) {
                throw new RuntimeException('Import filename was already used for different content.');
            }
            $db->commit();
            return false;
        }

        if (($payload['collector_type'] ?? null) === 'crowdsec') {
            $insert = $db->prepare(
                'INSERT OR IGNORE INTO firewall_snapshots
                    (host_id, hostname, platform, collected_at, active_decisions, alerts_total,
                     bouncers_total, decisions_json, ip_addresses_json)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
            );
            $insert->execute([
                $payload['host_id'],
                mb_substr($payload['hostname'], 0, 255),
                mb_substr($payload['platform'], 0, 255),
                $collectedAt,
                $payload['active_decisions'],
                $payload['alerts_total'],
                $payload['bouncers_total'],
                json_encode($payload['decisions'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR),
                json_encode($payload['ip_addresses'] ?? [], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
            ]);
            $inserted = $insert->rowCount() === 1;
            $fileInsert = $db->prepare(
                'INSERT INTO imported_files (filename, sha256, imported_at) VALUES (?, ?, ?)'
            );
            $fileInsert->execute([$filename, hash('sha256', $raw), gmdate('Y-m-d\TH:i:s+00:00')]);
            $db->commit();
            return $inserted;
        }

        $insert = $db->prepare(
            'INSERT OR IGNORE INTO snapshots
                (host_id, hostname, platform, collected_at, cpu_percent, ram_total, ram_used,
                     ram_percent, net_bytes_sent, net_bytes_recv, docker_available, ip_addresses_json)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
        );
        $insert->execute([
            $payload['host_id'],
            mb_substr($payload['hostname'], 0, 255),
            mb_substr($payload['platform'], 0, 255),
            $collectedAt,
            $payload['cpu_percent'],
            (int)$payload['ram_total'],
            (int)$payload['ram_used'],
            $payload['ram_percent'],
            (int)$payload['net_bytes_sent'],
            (int)$payload['net_bytes_recv'],
            (int)$payload['docker_available'],
            json_encode($payload['ip_addresses'] ?? [], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
        ]);
        $inserted = $insert->rowCount() === 1;
        if ($inserted) {
            $snapshotId = (int)$db->lastInsertId();
            $diskInsert = $db->prepare(
                'INSERT INTO disks (snapshot_id, mountpoint, total, used, free, percent) VALUES (?, ?, ?, ?, ?, ?)'
            );
            foreach ($payload['disks'] as $disk) {
                if (!is_array($disk) || !is_string($disk['mountpoint'] ?? null)) {
                    throw new RuntimeException('Invalid disk entry.');
                }
                $total = non_negative_number($disk['total'] ?? null, 'disk.total');
                $used = non_negative_number($disk['used'] ?? null, 'disk.used');
                $free = non_negative_number($disk['free'] ?? null, 'disk.free');
                $percent = non_negative_number($disk['percent'] ?? null, 'disk.percent');
                if ($percent > 100) {
                    throw new RuntimeException('Disk percentage must not exceed 100.');
                }
                $diskInsert->execute([
                    $snapshotId,
                    mb_substr($disk['mountpoint'], 0, 512),
                    (int)$total,
                    (int)$used,
                    (int)$free,
                    $percent,
                ]);
            }

            $containerInsert = $db->prepare(
                'INSERT INTO containers (snapshot_id, container_id, name, image, state, status) VALUES (?, ?, ?, ?, ?, ?)'
            );
            foreach ($payload['containers'] as $container) {
                if (!is_array($container)) {
                    throw new RuntimeException('Invalid container entry.');
                }
                $values = [];
                foreach (['container_id', 'name', 'image', 'state', 'status'] as $field) {
                    if (!is_string($container[$field] ?? null)) {
                        throw new RuntimeException('Invalid container entry.');
                    }
                    $values[] = mb_substr($container[$field], 0, match ($field) {
                        'container_id' => 128,
                        'name' => 255,
                        'image' => 512,
                        default => 255,
                    });
                }
                $containerInsert->execute([$snapshotId, ...$values]);
            }
            $softwareInsert = $db->prepare(
                'INSERT INTO software_inventory (host_id, hostname, platform, collected_at, scan_status, software_json)
                 VALUES (?, ?, ?, ?, ?, ?)
                 ON CONFLICT(host_id) DO UPDATE SET
                    hostname = excluded.hostname,
                    platform = excluded.platform,
                    collected_at = excluded.collected_at,
                    scan_status = excluded.scan_status,
                    software_json = excluded.software_json
                 WHERE excluded.collected_at >= software_inventory.collected_at'
            );
            $softwareInsert->execute([
                $payload['host_id'],
                mb_substr($payload['hostname'], 0, 255),
                mb_substr($payload['platform'], 0, 255),
                $collectedAt,
                $payload['software_scan_status'] ?? 'unsupported',
                json_encode($payload['software'] ?? [], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR),
            ]);
        }

        $fileInsert = $db->prepare(
            'INSERT INTO imported_files (filename, sha256, imported_at) VALUES (?, ?, ?)'
        );
        $fileInsert->execute([
            $filename,
            hash('sha256', $raw),
            gmdate('Y-m-d\TH:i:s+00:00'),
        ]);
        if ($inserted && ($payload['collector_type'] ?? null) !== 'crowdsec') {
            $latest = monitor_load_snapshots($db, (string)$payload['host_id'], null, 1);
            if ($latest) {
                $alertEvents = monitor_update_alert_states($db, $latest[0]);
            }
        }
        $db->commit();
        monitor_dispatch_alert_events($db, $alertEvents);
        return $inserted;
    } catch (Throwable $error) {
        if ($db->inTransaction()) {
            $db->rollBack();
        }
        throw $error;
    }
}

function sftp_url(string $host, int $port, string $path, bool $directory = false): string
{
    $hostPart = str_contains($host, ':') ? '[' . $host . ']' : $host;
    $segments = array_values(array_filter(explode('/', trim($path, '/')), static fn(string $part): bool => $part !== ''));
    if (in_array('.', $segments, true) || in_array('..', $segments, true)) {
        throw new RuntimeException('SFTP paths must not contain relative segments.');
    }
    $encodedPath = implode('/', array_map('rawurlencode', $segments));
    return 'sftp://' . $hostPart . ':' . $port . '/' . $encodedPath . ($directory && $encodedPath !== '' ? '/' : '');
}

function sftp_request(
    string $url,
    string $username,
    string $password,
    int $maxBytes = MAX_FILE_SIZE
): string {
    $curl = curl_init($url);
    if ($curl === false) {
        throw new RuntimeException('Could not initialize SFTP request.');
    }

    $content = '';
    $tooLarge = false;
    $options = [
        CURLOPT_USERNAME => $username,
        CURLOPT_PASSWORD => $password,
        CURLOPT_RETURNTRANSFER => false,
        CURLOPT_CONNECTTIMEOUT => 30,
        CURLOPT_TIMEOUT => 120,
        CURLOPT_SSL_VERIFYHOST => false,
        CURLOPT_WRITEFUNCTION => static function ($handle, string $chunk) use (&$content, &$tooLarge, $maxBytes): int {
            if (strlen($content) + strlen($chunk) > $maxBytes) {
                $tooLarge = true;
                return 0;
            }
            $content .= $chunk;
            return strlen($chunk);
        },
    ];
    if (!curl_setopt_array($curl, $options)) {
        $error = curl_error($curl);
        curl_close($curl);
        throw new RuntimeException('Could not configure SFTP request: ' . $error);
    }
    $result = curl_exec($curl);
    $error = curl_error($curl);
    curl_close($curl);

    if ($tooLarge) {
        throw new LengthException('SFTP response exceeds the allowed size limit.');
    }
    if ($result === false) {
        throw new RuntimeException('SFTP request failed: ' . $error);
    }
    return $content;
}

function sftp_delete_file(
    string $directoryUrl,
    string $username,
    string $password,
    string $remoteDir,
    string $filename
): void {
    if (!preg_match('/^[A-Za-z0-9._-]+\.json$/D', $filename)) {
        throw new RuntimeException('Invalid SFTP filename for deletion.');
    }

    $remotePath = '/' . trim($remoteDir, '/') . '/' . $filename;
    $remotePath = str_replace(
        ['\\', '"'],
        ['\\\\', '\\"'],
        $remotePath
    );

    $curl = curl_init($directoryUrl);
    if ($curl === false) {
        throw new RuntimeException('Could not initialize SFTP deletion request.');
    }

    $options = [
        CURLOPT_USERNAME => $username,
        CURLOPT_PASSWORD => $password,
        CURLOPT_RETURNTRANSFER => false,
        CURLOPT_CONNECTTIMEOUT => 30,
        CURLOPT_TIMEOUT => 120,
        CURLOPT_SSL_VERIFYHOST => false,
        CURLOPT_QUOTE => ['rm "' . $remotePath . '"'],
        CURLOPT_WRITEFUNCTION => static fn($handle, string $chunk): int => strlen($chunk),
    ];
    if (!curl_setopt_array($curl, $options)) {
        $error = curl_error($curl);
        curl_close($curl);
        throw new RuntimeException('Could not configure SFTP deletion request: ' . $error);
    }

    $result = curl_exec($curl);
    $error = curl_error($curl);
    curl_close($curl);

    if ($result === false) {
        throw new RuntimeException('Could not delete SFTP file: ' . $error);
    }
}


function snapshot_files_from_listing(string $listing): array
{
    $files = [];
    foreach (preg_split('/\r?\n/', trim($listing)) ?: [] as $line) {
        $line = trim($line);
        if (preg_match('/^[A-Za-z0-9._-]+\.json$/D', $line)) {
            $files[] = $line;
            continue;
        }
        if (preg_match(
            '/^[bcdlps-][rwxStTs-]{9}\s+\d+\s+\S+\s+\S+\s+\d+\s+\S+\s+\d+\s+(?:\d{2}:\d{2}|\d{4})\s+([A-Za-z0-9._-]+\.json)$/D',
            $line,
            $matches
        )) {
            $files[] = $matches[1];
        }
    }
    return array_values(array_unique($files));
}

function run_import(): void
{
    if (PHP_SAPI !== 'cli') {
        http_response_code(404);
        exit;
    }
    if (SFTP_HOST === '' || SFTP_USERNAME === '' || SFTP_PASSWORD === '') {
        throw new RuntimeException('Please set SFTP_HOST, SFTP_USERNAME, and SFTP_PASSWORD in import_ftp.php.');
    }
    if (!in_array('sftp', curl_version()['protocols'], true)) {
        throw new RuntimeException('The PHP cURL library in this image does not support SFTP.');
    }

    $imported = 0;
    $skipped = 0;
    $deleted = 0;
    $deleteErrors = 0;
    $baseUrl = sftp_url(SFTP_HOST, SFTP_PORT, SFTP_REMOTE_DIR, true);
    $listing = sftp_request($baseUrl, SFTP_USERNAME, SFTP_PASSWORD, 4 * 1024 * 1024);
    $db = monitor_db();
    foreach (snapshot_files_from_listing($listing) as $filename) {
        $alreadyImported = $db->prepare('SELECT 1 FROM imported_files WHERE filename = ?');
        $alreadyImported->execute([$filename]);
        if ($alreadyImported->fetchColumn()) {
            $skipped++;
            try {
                sftp_delete_file($baseUrl, SFTP_USERNAME, SFTP_PASSWORD, SFTP_REMOTE_DIR, $filename);
                $deleted++;
            } catch (Throwable $error) {
                $deleteErrors++;
                error_log("infrawatchtower-import: {$filename}: already imported but could not be deleted: " . $error->getMessage());
            }
            continue;
        }

        try {
            $fileUrl = $baseUrl . rawurlencode($filename);
            $raw = sftp_request($fileUrl, SFTP_USERNAME, SFTP_PASSWORD);
            $wasInserted = import_snapshot($db, $filename, $raw);
        } catch (LengthException $error) {
            error_log("infrawatchtower-import: {$filename}: " . $error->getMessage());
            $skipped++;
            continue;
        } catch (Throwable $error) {
            error_log("infrawatchtower-import: {$filename}: " . $error->getMessage());
            $skipped++;
            continue;
        }

        if ($wasInserted) {
            $imported++;
        } else {
            $skipped++;
        }
        try {
            sftp_delete_file($baseUrl, SFTP_USERNAME, SFTP_PASSWORD, SFTP_REMOTE_DIR, $filename);
            $deleted++;
        } catch (Throwable $error) {
            $deleteErrors++;
            error_log("infrawatchtower-import: {$filename}: imported but could not be deleted: " . $error->getMessage());
        }
    }
    $database = getenv('MONITOR_DB') ?: __DIR__ . '/monitor.db';
    fwrite(STDOUT, "SFTP import complete: {$imported} new, {$skipped} skipped, {$deleted} SFTP files deleted, {$deleteErrors} deletion errors; database: {$database}\n");
}

if (PHP_SAPI === 'cli' && realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) {
    try {
        run_import();
    } catch (Throwable $error) {
        fwrite(STDERR, 'SFTP import failed: ' . $error->getMessage() . PHP_EOL);
        exit(1);
    }
}
