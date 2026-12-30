<?php
declare(strict_types=1);

require_once __DIR__ . '/db.php';
require_once __DIR__ . '/network_map.php';
require_once __DIR__ . '/auth_session.php';

function map_respond(array $data, int $status): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    exit;
}

try {
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
        header('Allow: POST');
        map_respond(['error' => 'Method not allowed.'], 405);
    }
    auth_require(monitor_db());

    $contentType = strtolower(trim(explode(';', $_SERVER['CONTENT_TYPE'] ?? '')[0]));
    if ($contentType !== 'application/json') {
        map_respond(['error' => 'Content-Type must be application/json.'], 415);
    }
    $raw = file_get_contents('php://input', false, null, 0, 131073);
    if ($raw === false) {
        map_respond(['error' => 'Could not read request body.'], 400);
    }
    if (strlen($raw) > 131072) {
        map_respond(['error' => 'Network map exceeds the 128 KiB limit.'], 413);
    }
    try {
        $map = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        $saved = network_map_save(monitor_db(), $map);
    } catch (JsonException | RuntimeException $error) {
        map_respond(['error' => $error->getMessage()], 400);
    }
    map_respond(['status' => 'saved', ...$saved], 200);
} catch (Throwable $error) {
    error_log('InfraWatch network map: ' . $error->getMessage());
    map_respond(['error' => 'Internal network map error.'], 500);
}
