<?php
declare(strict_types=1);

function network_map_validate(mixed $map): array
{
    $nodeTypes = [
        'router', 'switch', 'gateway', 'vpn', 'server', 'firewall', 'client', 'nas',
        'access_point', 'modem', 'load_balancer', 'printer', 'iot', 'cloud',
        'web_server', 'ftp_server', 'reverse_proxy',
    ];
    if (!is_array($map) || !is_array($map['nodes'] ?? null) || !array_is_list($map['nodes'])
        || !is_array($map['links'] ?? null) || !array_is_list($map['links'])
        || count($map['nodes']) > 100 || count($map['links']) > 250) {
        throw new RuntimeException('Invalid network topology.');
    }

    $nodeIds = [];
    foreach ($map['nodes'] as $node) {
        if (!is_array($node) || !is_string($node['id'] ?? null)
            || !preg_match('/^[A-Za-z0-9._-]{1,64}$/D', $node['id'])
            || isset($nodeIds[$node['id']])
            || !is_string($node['label'] ?? null) || trim($node['label']) === '' || mb_strlen($node['label']) > 128
            || !in_array($node['type'] ?? null, $nodeTypes, true)
            || (isset($node['host_id']) && (!is_string($node['host_id'])
                || !preg_match('/^[A-Za-z0-9._-]{1,128}$/D', $node['host_id'])))
            || !is_numeric($node['x'] ?? null) || !is_numeric($node['y'] ?? null)
            || !is_finite((float)$node['x']) || !is_finite((float)$node['y'])
            || $node['x'] < 100 || $node['x'] > 900 || $node['y'] < 50 || $node['y'] > 550) {
            throw new RuntimeException('Invalid network node.');
        }
        $nodeIds[$node['id']] = true;
    }
    foreach ($map['links'] as $link) {
        if (!is_array($link) || !is_string($link['from'] ?? null) || !isset($nodeIds[$link['from']])
            || !is_string($link['to'] ?? null) || !isset($nodeIds[$link['to']])
            || (isset($link['label']) && (!is_string($link['label']) || mb_strlen($link['label']) > 128))) {
            throw new RuntimeException('Invalid network link.');
        }
    }

    return ['nodes' => $map['nodes'], 'links' => $map['links']];
}

function network_map_load(PDO $db): array
{
    $raw = $db->query('SELECT map_json FROM network_map WHERE id = 1')->fetchColumn();
    if (!is_string($raw)) {
        throw new RuntimeException('Network topology is not initialized.');
    }
    return network_map_validate(json_decode($raw, true, 512, JSON_THROW_ON_ERROR));
}

function network_map_save(PDO $db, mixed $map): array
{
    $validated = network_map_validate($map);
    if (!$db->query('SELECT 1 FROM network_map WHERE id = 1')->fetchColumn()) {
        throw new RuntimeException('Network topology is not initialized.');
    }
    $statement = $db->prepare(
        'UPDATE network_map SET map_json = ?, updated_at = ? WHERE id = 1'
    );
    $statement->execute([
        json_encode($validated, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR),
        gmdate('Y-m-d\TH:i:s+00:00'),
    ]);
    return $validated;
}
