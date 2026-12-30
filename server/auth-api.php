<?php
declare(strict_types=1);

require_once __DIR__ . '/db.php';
require_once __DIR__ . '/auth_session.php';

function auth_respond(array $data, int $status = 200): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    exit;
}

function auth_read_json(): array
{
    $contentType = strtolower(trim(explode(';', $_SERVER['CONTENT_TYPE'] ?? '')[0]));
    if ($contentType !== 'application/json') {
        auth_respond(['error' => 'Content-Type must be application/json.'], 415);
    }
    $raw = file_get_contents('php://input', false, null, 0, 8193);
    if ($raw === false) {
        auth_respond(['error' => 'Could not read request body.'], 400);
    }
    if (strlen($raw) > 8192) {
        auth_respond(['error' => 'Request body is too large.'], 413);
    }
    try {
        $data = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
    } catch (JsonException) {
        auth_respond(['error' => 'Request body is not valid JSON.'], 400);
    }
    if (!is_array($data)) {
        auth_respond(['error' => 'Request body must be a JSON object.'], 400);
    }
    return $data;
}

try {
    auth_start_session();
    $db = monitor_db();
    $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
    if ($method === 'GET') {
        $user = auth_current_user($db);
        auth_respond([
            'authenticated' => $user !== null,
            'username' => $user['username'] ?? null,
            'must_change_password' => $user !== null && (int)$user['must_change_password'] === 1,
        ]);
    }
    if ($method !== 'POST') {
        header('Allow: GET, POST');
        auth_respond(['error' => 'Method not allowed.'], 405);
    }

    $data = auth_read_json();
    $action = $data['action'] ?? null;
    if ($action === 'login') {
        $username = $data['username'] ?? null;
        $password = $data['password'] ?? null;
        if (!is_string($username) || !is_string($password)) {
            auth_respond(['error' => 'Username and password are required.'], 400);
        }
        $statement = $db->prepare(
            'SELECT id, username, password_hash, auth_version, must_change_password
             FROM auth_settings WHERE id = 1'
        );
        $statement->execute();
        $user = $statement->fetch();
        if (!$user || !hash_equals($user['username'], $username)
            || !password_verify($password, $user['password_hash'])) {
            auth_respond(['error' => 'Invalid username or password.'], 401);
        }
        session_regenerate_id(true);
        $_SESSION = [
            'user_id' => 1,
            'auth_version' => (int)$user['auth_version'],
            'last_activity' => time(),
        ];
        auth_respond([
            'authenticated' => true,
            'username' => $user['username'],
            'must_change_password' => (int)$user['must_change_password'] === 1,
        ]);
    }

    if ($action === 'logout') {
        auth_clear_session();
        auth_respond(['authenticated' => false]);
    }

    auth_respond(['error' => 'Unknown authentication action.'], 400);
} catch (Throwable $error) {
    error_log('InfraWatch authentication: ' . $error->getMessage());
    auth_respond(['error' => 'Internal authentication error.'], 500);
}
