<?php
declare(strict_types=1);

require_once __DIR__ . '/import_ftp.php';
require_once __DIR__ . '/geo_policy.php';

function ingest_respond(array $data, int $status): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    exit;
}

function ingest_is_authorized(PDO $db, string $hostId, string $authorization): bool
{
    if (!preg_match('/^Bearer ([A-Za-z0-9_-]{32,256})$/D', $authorization, $matches)) {
        return false;
    }

    $statement = $db->prepare('SELECT id, token_hash FROM collector_keys WHERE host_id = ?');
    $statement->execute([$hostId]);
    foreach ($statement->fetchAll() as $key) {
        if (password_verify($matches[1], $key['token_hash'])) {
            $update = $db->prepare('UPDATE collector_keys SET last_used_at = ? WHERE id = ?');
            $update->execute([gmdate('Y-m-d\TH:i:s+00:00'), (int)$key['id']]);
            return true;
        }
    }
    return false;
}

try {
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
        header('Allow: POST');
        ingest_respond(['error' => 'Method not allowed.'], 405);
    }

    $db = monitor_db();
    $geoSettings = $db->query('SELECT enabled, mode, countries_json FROM geo_settings WHERE id = 1')->fetch();
    if (!$geoSettings || !in_array((string)$geoSettings['enabled'], ['0', '1'], true)
        || !in_array($geoSettings['mode'], ['allowlist', 'blocklist'], true)) {
        throw new RuntimeException('Country policy configuration is unavailable or invalid.');
    }
    $countries = json_decode($geoSettings['countries_json'], true, 512, JSON_THROW_ON_ERROR);
    if (!geo_is_valid_country_list($countries)) {
        throw new RuntimeException('Country policy configuration is invalid.');
    }
    if ((int)$geoSettings['enabled'] === 1) {
        $countryHeader = getenv('GEOFENCE_COUNTRY_HEADER') ?: 'HTTP_X_COUNTRY_CODE';
        if (!in_array($countryHeader, ['HTTP_X_COUNTRY_CODE', 'HTTP_CF_IPCOUNTRY'], true)) {
            throw new RuntimeException('GEOFENCE_COUNTRY_HEADER must select a supported trusted proxy header.');
        }
        $country = strtoupper(trim((string)($_SERVER[$countryHeader] ?? '')));
        if (!geo_is_known_country_code($country)) {
            ingest_respond(['error' => 'Upload country could not be determined.'], 403);
        }

        $selected = in_array($country, $countries, true);
        $countryAllowed = $geoSettings['mode'] === 'allowlist' ? $selected : !$selected;
        if (!$countryAllowed) {
            ingest_respond(['error' => 'Upload country is blocked by the server policy.'], 403);
        }
    }

    $contentType = strtolower(trim(explode(';', $_SERVER['CONTENT_TYPE'] ?? '')[0]));
    if ($contentType !== 'application/json') {
        ingest_respond(['error' => 'Content-Type must be application/json.'], 415);
    }

    $raw = file_get_contents('php://input', false, null, 0, MAX_FILE_SIZE + 1);
    if ($raw === false) {
        ingest_respond(['error' => 'Could not read request body.'], 400);
    }
    if (strlen($raw) > MAX_FILE_SIZE) {
        ingest_respond(['error' => 'Request body exceeds the 2 MiB limit.'], 413);
    }

    try {
        $payload = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
    } catch (JsonException) {
        ingest_respond(['error' => 'Request body is not valid JSON.'], 400);
    }
    if (!is_array($payload) || !is_string($payload['host_id'] ?? null)
        || !preg_match(HOST_ID_PATTERN, $payload['host_id'])) {
        ingest_respond(['error' => 'Invalid host_id.'], 400);
    }
    if (!ingest_is_authorized($db, $payload['host_id'], $_SERVER['HTTP_AUTHORIZATION'] ?? '')) {
        ingest_respond(['error' => 'Unauthorized.'], 401);
    }

    try {
        $collectedAt = validate_payload($payload);
    } catch (Throwable $error) {
        ingest_respond(['error' => $error->getMessage()], 400);
    }

    $type = is_crowdsec_payload($payload) ? 'crowdsec' : 'snapshot';
    $timestamp = (new DateTimeImmutable($collectedAt))->format('Ymd\THis\Z');
    $filename = sprintf(
        'direct-%s-%s-%s-%s.json',
        $type,
        $payload['host_id'],
        $timestamp,
        hash('sha256', $raw)
    );
    $inserted = import_snapshot($db, $filename, $raw);
    ingest_respond(['status' => $inserted ? 'stored' : 'duplicate'], $inserted ? 201 : 200);
} catch (Throwable $error) {
    error_log('InfraWatch upload: ' . $error->getMessage());
    ingest_respond(['error' => 'Internal upload error.'], 500);
}
