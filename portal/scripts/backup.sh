#!/usr/bin/env bash
set -euo pipefail

TIMESTAMP=$(date +%Y%m%d_%H%M%S)
BACKUP_DIR="/opt/meridian/backups"
DB_NAME="meridian"
DB_USER="meridian_app"
DB_PASS="m3r1d1an_db"
DB_HOST="${DB_HOST:-localhost}"
DOCSTORE="/opt/meridian/docstore"
RETAIN_DAYS=30

mkdir -p "$BACKUP_DIR"

echo "[$(date)] Starting MERIDIAN backup..."

PGPASSWORD="$DB_PASS" pg_dump -h "$DB_HOST" -U "$DB_USER" "$DB_NAME" \
    --format=custom --compress=9 \
    -f "$BACKUP_DIR/meridian_db_$TIMESTAMP.dump"

echo "[$(date)] Database backup complete."

tar czf "$BACKUP_DIR/meridian_docstore_$TIMESTAMP.tar.gz" \
    -C "$(dirname $DOCSTORE)" "$(basename $DOCSTORE)"

echo "[$(date)] Document store backup complete."

tar czf "$BACKUP_DIR/meridian_config_$TIMESTAMP.tar.gz" \
    /etc/meridian/ /opt/meridian/certs/ /opt/meridian/.env 2>/dev/null || true

echo "[$(date)] Config backup complete."

find "$BACKUP_DIR" -type f -mtime +$RETAIN_DAYS -delete

echo "[$(date)] Cleanup of backups older than $RETAIN_DAYS days complete."

TOTAL_SIZE=$(du -sh "$BACKUP_DIR" | cut -f1)
echo "[$(date)] Backup finished. Total backup size: $TOTAL_SIZE"
echo "[$(date)] Files in backup directory:"
ls -lh "$BACKUP_DIR"/meridian_*_$TIMESTAMP.*
