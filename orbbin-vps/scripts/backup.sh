#!/usr/bin/env sh
set -eu
if [ ! -f .env ]; then echo ".env missing" >&2; exit 1; fi
set -a; . ./.env; set +a
mkdir -p backups
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
docker compose exec -T db pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB" | gzip > "backups/orbbin-${STAMP}.sql.gz"
echo "Backup written to backups/orbbin-${STAMP}.sql.gz"
