<?php
declare(strict_types=1);

require_once __DIR__ . '/db.php';
require_once __DIR__ . '/auth_session.php';
require_once __DIR__ . '/geo_policy.php';

function settings_respond(array $data, int $status = 200): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    exit;
}

function settings_read_json(): array
{
    $contentType = strtolower(trim(explode(';', $_SERVER['CONTENT_TYPE'] ?? '')[0]));
    if ($contentType !== 'application/json') {
        settings_respond(['error' => 'Content-Type must be application/json.'], 415);
    }
    $raw = file_get_contents('php://input', false, null, 0, 8193);
    if ($raw === false) {
        settings_respond(['error' => 'Could not read request body.'], 400);
    }
    if (strlen($raw) > 8192) {
        settings_respond(['error' => 'Request body is too large.'], 413);
    }
    try {
        $data = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
    } catch (JsonException) {
        settings_respond(['error' => 'Request body is not valid JSON.'], 400);
    }
    if (!is_array($data)) {
        settings_respond(['error' => 'Request body must be a JSON object.'], 400);
    }
    return $data;
}

try {
    $db = monitor_db();
    $user = auth_require($db, true);
    $mustChangePassword = (int)$user['must_change_password'] === 1;
    $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
    if ($method === 'GET') {
        if ($mustChangePassword) {
            settings_respond([
                'username' => $user['username'],
                'must_change_password' => true,
            ]);
        }
        $keys = $db->query(
            'SELECT id, host_id, created_at, last_used_at
             FROM collector_keys ORDER BY created_at DESC, id DESC'
        )->fetchAll();
        $geoSettings = $db->query(
            'SELECT enabled, mode, countries_json FROM geo_settings WHERE id = 1'
        )->fetch();
        if (!$geoSettings) {
            throw new RuntimeException('Country policy configuration is unavailable.');
        }
        $policyCountries = json_decode($geoSettings['countries_json'], true, 512, JSON_THROW_ON_ERROR);
        if (!in_array((string)$geoSettings['enabled'], ['0', '1'], true)
            || !in_array($geoSettings['mode'], ['allowlist', 'blocklist'], true)
            || !geo_is_valid_country_list($policyCountries)) {
            throw new RuntimeException('Country policy configuration is invalid.');
        }
        settings_respond([
            'username' => $user['username'],
            'keys' => $keys,
            'country_policy' => [
                'enabled' => (int)$geoSettings['enabled'] === 1,
                'mode' => $geoSettings['mode'],
                'countries' => $policyCountries,
            ],
            'country_codes' => geo_country_codes(),
        ]);
    }
    if ($method !== 'POST') {
        header('Allow: GET, POST');
        settings_respond(['error' => 'Method not allowed.'], 405);
    }

    $data = settings_read_json();
    $action = $data['action'] ?? null;
    if ($mustChangePassword && $action !== 'change_password') {
        settings_respond(['error' => 'Change the initial password before continuing.'], 403);
    }
    if ($action === 'create_key') {
        $hostId = $data['host_id'] ?? null;
        if (!is_string($hostId) || !preg_match('/^[A-Za-z0-9._-]{1,128}$/D', $hostId)) {
            settings_respond(['error' => 'Host ID must contain 1-128 letters, numbers, dots, underscores, or hyphens.'], 400);
        }
        $token = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
        $statement = $db->prepare(
            'INSERT INTO collector_keys (host_id, token_hash, created_at) VALUES (?, ?, ?)'
        );
        $statement->execute([$hostId, password_hash($token, PASSWORD_DEFAULT), gmdate('Y-m-d\TH:i:s+00:00')]);
        settings_respond([
            'id' => (int)$db->lastInsertId(),
            'host_id' => $hostId,
            'token' => $token,
            'message' => 'Copy this key now. It cannot be shown again.',
        ], 201);
    }

    if ($action === 'revoke_key') {
        $keyId = filter_var($data['id'] ?? null, FILTER_VALIDATE_INT);
        if ($keyId === false || $keyId < 1) {
            settings_respond(['error' => 'A valid key ID is required.'], 400);
        }
        $statement = $db->prepare('DELETE FROM collector_keys WHERE id = ?');
        $statement->execute([$keyId]);
        if ($statement->rowCount() !== 1) {
            settings_respond(['error' => 'Collector key not found.'], 404);
        }
        settings_respond(['status' => 'revoked']);
    }

    if ($action === 'set_country_policy') {
        $enabled = $data['enabled'] ?? null;
        $mode = $data['mode'] ?? null;
        $countries = $data['countries'] ?? null;
        if (!is_bool($enabled)
            || !in_array($mode, ['allowlist', 'blocklist'], true)
            || !geo_is_valid_country_list($countries)) {
            settings_respond(['error' => 'Choose whether to enforce the country policy and provide a valid policy and country list.'], 400);
        }
        $update = $db->prepare(
            'UPDATE geo_settings SET enabled = ?, mode = ?, countries_json = ? WHERE id = 1'
        );
        $update->execute([
            $enabled ? 1 : 0,
            $mode,
            json_encode(array_values($countries), JSON_THROW_ON_ERROR),
        ]);
        settings_respond([
            'status' => 'saved',
            'country_policy' => [
                'enabled' => $enabled,
                'mode' => $mode,
                'countries' => array_values($countries),
            ],
        ]);
    }

    if ($action === 'change_password') {
        $currentPassword = $data['current_password'] ?? null;
        $newPassword = $data['new_password'] ?? null;
        if (!is_string($currentPassword) || !is_string($newPassword)
            || strlen($newPassword) < 12 || strlen($newPassword) > 72) {
            settings_respond(['error' => 'Enter the current password and a new password of 12-72 bytes.'], 400);
        }
        $statement = $db->query('SELECT password_hash, auth_version FROM auth_settings WHERE id = 1');
        $settings = $statement->fetch();
        if (!$settings || !password_verify($currentPassword, $settings['password_hash'])) {
            settings_respond(['error' => 'Current password is incorrect.'], 401);
        }
        if (hash_equals($currentPassword, $newPassword)) {
            settings_respond(['error' => 'The new password must be different from the current password.'], 400);
        }
        $newVersion = (int)$settings['auth_version'] + 1;
        $update = $db->prepare(
            'UPDATE auth_settings
             SET password_hash = ?, auth_version = ?, must_change_password = 0
             WHERE id = 1'
        );
        $update->execute([password_hash($newPassword, PASSWORD_DEFAULT), $newVersion]);
        session_regenerate_id(true);
        $_SESSION['auth_version'] = $newVersion;
        $_SESSION['last_activity'] = time();
        settings_respond(['status' => 'password_changed']);
    }

    settings_respond(['error' => 'Unknown settings action.'], 400);
} catch (Throwable $error) {
    error_log('InfraWatch settings: ' . $error->getMessage());
    settings_respond(['error' => 'Internal settings error.'], 500);
}
