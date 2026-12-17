#!/bin/sh
set -u

interval="${IMPORT_INTERVAL_SECONDS:-300}"
case "$interval" in
    ''|*[!0-9]*)
        echo "IMPORT_INTERVAL_SECONDS must be a positive integer." >&2
        exit 1
        ;;
esac
if [ "$interval" -lt 1 ]; then
    echo "IMPORT_INTERVAL_SECONDS must be at least 1." >&2
    exit 1
fi

while :; do
    php /var/www/html/server/import_ftp.php || echo "infrawatchtower: Import failed; next attempt in ${interval}s." >&2
    sleep "$interval" &
    sleep_pid=$!
    wait "$sleep_pid"
done
