<?php
declare(strict_types=1);

const AUTH_IDLE_TIMEOUT_SECONDS = 28800;

function auth_start_session(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }

    ini_set('session.use_only_cookies', '1');
    ini_set('session.use_strict_mode', '1');
    ini_set('session.gc_maxlifetime', (string)AUTH_IDLE_TIMEOUT_SECONDS);
    session_name('infrawatchtower_session');
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'secure' => true,
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
    if (!session_start()) {
        throw new RuntimeException('Could not start the authentication session.');
    }
}

function auth_clear_session(): void
{
    if (session_status() !== PHP_SESSION_ACTIVE) {
        return;
    }
    $_SESSION = [];
    $params = session_get_cookie_params();
    setcookie(session_name(), '', [
        'expires' => time() - 42000,
        'path' => $params['path'],
        'secure' => true,
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
    session_destroy();
}

function auth_current_user(PDO $db): ?array
{
    $userId = $_SESSION['user_id'] ?? null;
    $sessionVersion = $_SESSION['auth_version'] ?? null;
    $lastActivity = $_SESSION['last_activity'] ?? null;
    if ($userId !== 1 || !is_int($sessionVersion) || !is_int($lastActivity)
        || time() - $lastActivity > AUTH_IDLE_TIMEOUT_SECONDS) {
        auth_clear_session();
        return null;
    }

    $statement = $db->query(
        'SELECT id, username, auth_version, must_change_password
         FROM auth_settings WHERE id = 1'
    );
    $user = $statement->fetch();
    if (!$user || (int)$user['auth_version'] !== $sessionVersion) {
        auth_clear_session();
        return null;
    }

    $_SESSION['last_activity'] = time();
    return $user;
}

function auth_require(PDO $db, bool $allowPasswordChange = false): array
{
    auth_start_session();
    $user = auth_current_user($db);
    if ($user === null) {
        http_response_code(401);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        echo '{"error":"Authentication required."}';
        exit;
    }
    if (!$allowPasswordChange && (int)$user['must_change_password'] === 1) {
        http_response_code(403);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        echo '{"error":"Change the initial password before continuing."}';
        exit;
    }
    return $user;
}
