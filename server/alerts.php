<?php
declare(strict_types=1);

function monitor_alert_metrics(array $snapshot): array
{
    $metrics = [
        'cpu_percent' => (float)$snapshot['cpu_percent'],
        'ram_percent' => (float)$snapshot['ram_percent'],
    ];
    foreach ($snapshot['disks'] as $disk) {
        $metrics['disk:' . $disk['mountpoint']] = (float)$disk['percent'];
    }
    return $metrics;
}

function monitor_alerts_for_snapshot(PDO $db, array $snapshot): array
{
    $statement = $db->prepare(
        'SELECT metric_key, threshold FROM host_alert_thresholds WHERE host_id = ? ORDER BY metric_key'
    );
    $statement->execute([$snapshot['host_id']]);
    $metrics = monitor_alert_metrics($snapshot);
    $alerts = [];
    foreach ($statement->fetchAll() as $row) {
        $metricKey = (string)$row['metric_key'];
        if (!array_key_exists($metricKey, $metrics)) {
            continue;
        }
        $threshold = (float)$row['threshold'];
        $alerts[] = [
            'metric_key' => $metricKey,
            'metric' => str_starts_with($metricKey, 'disk:')
                ? substr($metricKey, 5)
                : ($metricKey === 'cpu_percent' ? 'CPU' : 'Memory'),
            'value' => $metrics[$metricKey],
            'threshold' => $threshold,
            'active' => $metrics[$metricKey] >= $threshold,
        ];
    }
    return $alerts;
}

function monitor_update_alert_states(PDO $db, array $snapshot): array
{
    $hostId = (string)$snapshot['host_id'];
    $metrics = monitor_alert_metrics($snapshot);
    $thresholdStatement = $db->prepare(
        'SELECT metric_key, threshold FROM host_alert_thresholds WHERE host_id = ?'
    );
    $thresholdStatement->execute([$hostId]);
    $thresholds = [];
    foreach ($thresholdStatement->fetchAll() as $row) {
        $thresholds[(string)$row['metric_key']] = (float)$row['threshold'];
    }

    $statesStatement = $db->prepare(
        'SELECT metric_key, is_active FROM host_alert_states WHERE host_id = ?'
    );
    $statesStatement->execute([$hostId]);
    $previousStates = [];
    foreach ($statesStatement->fetchAll() as $row) {
        $previousStates[(string)$row['metric_key']] = (bool)$row['is_active'];
    }

    $upsert = $db->prepare(
        'INSERT INTO host_alert_states (host_id, metric_key, is_active, last_value, updated_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(host_id, metric_key) DO UPDATE SET
            is_active = excluded.is_active,
            last_value = excluded.last_value,
            updated_at = excluded.updated_at'
    );
    $events = [];
    $now = gmdate('Y-m-d\TH:i:s+00:00');
    foreach ($thresholds as $metricKey => $threshold) {
        if (!array_key_exists($metricKey, $metrics)) {
            continue;
        }
        $value = $metrics[$metricKey];
        $active = $value >= $threshold;
        $previousActive = $previousStates[$metricKey] ?? false;
        $upsert->execute([$hostId, $metricKey, $active ? 1 : 0, $value, $now]);
        if ($active !== $previousActive) {
            $events[] = [
                'event' => $active ? 'threshold_exceeded' : 'threshold_cleared',
                'host_id' => $hostId,
                'hostname' => (string)$snapshot['hostname'],
                'metric_key' => $metricKey,
                'metric' => str_starts_with($metricKey, 'disk:')
                    ? substr($metricKey, 5)
                    : ($metricKey === 'cpu_percent' ? 'CPU' : 'Memory'),
                'value' => $value,
                'threshold' => $threshold,
                'timestamp' => $now,
            ];
        }
    }

    $remove = $db->prepare('DELETE FROM host_alert_states WHERE host_id = ? AND metric_key = ?');
    foreach (array_diff_key($previousStates, $thresholds) as $metricKey => $_) {
        $remove->execute([$hostId, $metricKey]);
    }
    return $events;
}

function monitor_resolve_webhook(string $url): array
{
    if (strlen($url) > 2048) {
        throw new RuntimeException('Webhook URL must be at most 2048 characters.');
    }
    $parts = parse_url($url);
    if (!is_array($parts)
        || strtolower((string)($parts['scheme'] ?? '')) !== 'https'
        || empty($parts['host'])
        || isset($parts['user'])
        || isset($parts['pass'])
        || isset($parts['fragment'])
        || (isset($parts['port']) && (int)$parts['port'] !== 443)) {
        throw new RuntimeException('Webhook URL must be an HTTPS URL on port 443 without embedded credentials or a fragment.');
    }

    $host = strtolower((string)$parts['host']);
    if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $addresses = [$host];
    } elseif (filter_var($host, FILTER_VALIDATE_IP)) {
        throw new RuntimeException('IPv6 webhook addresses are not supported.');
    } else {
        if (filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) === false) {
            throw new RuntimeException('Webhook hostname is invalid.');
        }
        $records = dns_get_record($host, DNS_A);
        $addresses = is_array($records)
            ? array_values(array_unique(array_filter(array_map(
                static fn(array $record): string => (string)($record['ip'] ?? ''),
                $records
            ))))
            : [];
    }
    if (!$addresses) {
        throw new RuntimeException('Webhook hostname did not resolve to an IPv4 address.');
    }
    foreach ($addresses as $address) {
        if (!filter_var(
            $address,
            FILTER_VALIDATE_IP,
            FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
        )) {
            throw new RuntimeException('Webhook hostname must resolve only to public IPv4 addresses.');
        }
    }
    return ['url' => $url, 'host' => $host, 'address' => $addresses[0]];
}

function monitor_send_webhook(string $url, array $event): void
{
    if (!function_exists('curl_init')) {
        throw new RuntimeException('PHP cURL extension is required for webhook delivery.');
    }
    $target = monitor_resolve_webhook($url);
    $curl = curl_init($target['url']);
    if ($curl === false) {
        throw new RuntimeException('Could not initialize webhook request.');
    }
    $payload = json_encode($event, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    if (!curl_setopt_array($curl, [
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => $payload,
        CURLOPT_HTTPHEADER => [
            'Accept: application/json',
            'Content-Type: application/json',
            'User-Agent: InfraWatchtower/1.0',
            'X-InfraWatch-Event: ' . $event['event'],
        ],
        CURLOPT_CONNECTTIMEOUT => 3,
        CURLOPT_TIMEOUT => 5,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_MAXREDIRS => 0,
        CURLOPT_PROXY => '',
        CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
        CURLOPT_IPRESOLVE => CURL_IPRESOLVE_V4,
        CURLOPT_RESOLVE => [$target['host'] . ':443:' . $target['address']],
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_RETURNTRANSFER => true,
    ])) {
        $error = curl_error($curl);
        curl_close($curl);
        throw new RuntimeException('Could not configure webhook request: ' . ($error ?: 'unknown cURL error'));
    }
    $response = curl_exec($curl);
    $status = (int)curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
    $error = curl_error($curl);
    curl_close($curl);
    if ($response === false || $status < 200 || $status >= 300) {
        throw new RuntimeException(
            $response === false
                ? 'Webhook delivery failed: ' . ($error ?: 'network error')
                : "Webhook returned HTTP {$status}."
        );
    }
}

function monitor_dispatch_alert_events(PDO $db, array $events): void
{
    if (!$events) {
        return;
    }
    $url = (string)$db->query('SELECT webhook_url FROM webhook_settings WHERE id = 1')->fetchColumn();
    if ($url === '') {
        return;
    }
    foreach ($events as $event) {
        try {
            monitor_send_webhook($url, $event);
        } catch (Throwable $error) {
            error_log('InfraWatch alert webhook: ' . $error->getMessage());
        }
    }
}
