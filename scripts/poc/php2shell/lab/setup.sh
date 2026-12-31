#!/bin/bash
# -----------------------------------------------------------------------------
# MANUAL RESEARCH FIXTURE — NOT PART OF THE ARTEX RUNTIME
# -----------------------------------------------------------------------------
# This script builds a local PHP/nginx lab for offline analysis of the
# session.upload_progress LFI-to-RCE chain. It is intentionally kept under
# scripts/poc/php2shell/ and is NOT copied into the ARTEX container image.
# It must only be run manually by a researcher on an isolated host, never
# automatically by the ARTEX agent or against production targets.
#
# Before using this fixture:
#   1. Replace the image placeholders below with digest-pinned, patched images.
#   2. Verify PHP and nginx package versions are fixed for:
#        CVE-2026-109618, CVE-2026-109619, CVE-2026-129289 (PHP-FPM)
#        CVE-2026-123007, CVE-2026-123633 (nginx)
#   3. Keep all published ports bound to 127.0.0.1.
#   4. Never re-enable privileged containers or unconfined seccomp.
# -----------------------------------------------------------------------------
set -e

echo "Setting up PHP/nginx offline research lab environment..."

cd "$(dirname "$0")"

# Create webroot
mkdir -p webroot/app webroot/api webroot/reader

cat > webroot/index.php << 'EOF'
<?php
session_start();
echo "PHP " . PHP_VERSION . "\n";
echo "SAPI " . php_sapi_name() . "\n";
echo "upload_progress " . ini_get('session.upload_progress.enabled') . "\n";
echo "OK\n";
EOF

cat > webroot/nosession.php << 'EOF'
<?php
echo "PHP " . PHP_VERSION . "\nno session_start\n";
EOF

# Directory with php_serialize handler
echo "session.serialize_handler = php_serialize" > webroot/app/.user.ini
cp webroot/nosession.php webroot/app/upload.php

# Directory with php handler
echo "session.serialize_handler = php" > webroot/api/.user.ini
cp webroot/nosession.php webroot/api/endpoint.php

# LFI simulation (for Chain 1 verification)
cat > webroot/vuln.php << 'EOF'
<?php
$page = $_GET['page'] ?? 'home';
include($page);
EOF

# PHP configuration
cat > php.ini << 'EOF'
[Session]
session.save_handler = files
session.save_path = /tmp/sessions
session.use_strict_mode = 0
session.use_cookies = 1
session.use_only_cookies = 0
session.upload_progress.enabled = On
session.upload_progress.cleanup = Off
session.upload_progress.prefix = upload_progress_
session.upload_progress.name = PHP_SESSION_UPLOAD_PROGRESS
session.upload_progress.freq = 1%
session.upload_progress.min_freq = 0

[PHP]
display_errors = On
error_reporting = E_ALL
file_uploads = On
post_max_size = 128M
upload_max_filesize = 128M
EOF

# Nginx config
cat > nginx.conf << 'EOF'
server {
    listen 80;
    root /var/www/html;
    index index.php;
    client_max_body_size 128m;
    location / { try_files $uri $uri/ /index.php?$query_string; }
    location ~ \.php$ {
        fastcgi_pass php:9000;
        fastcgi_index index.php;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        include fastcgi_params;
        fastcgi_request_buffering off;
    }
}
EOF

# Docker Compose
# NOTE: image lines are placeholders. Replace with digest-pinned, patched images
# before running this fixture. Example:
#   image: php:8.2-fpm@sha256:<digest-of-patched-8.2.35-or-later>
#   image: nginx:alpine@sha256:<digest-of-patched-alpine-nginx>
cat > docker-compose.yml << 'EOF'
services:
  php:
    # TODO: replace with digest-pinned patched image before use
    image: php:PLACEHOLDER-REPLACE-WITH-DIGEST-PINNED-PATCHED-FPM
    container_name: php2shell-lab
    ports: ["127.0.0.1:9000:9000"]
    volumes:
      - ./webroot:/var/www/html
      - ./php.ini:/usr/local/etc/php/php.ini
    # No privileged containers, no unconfined seccomp.
    command: >
      bash -c "mkdir -p /tmp/sessions && chmod 1777 /tmp/sessions && php-fpm"

  nginx:
    # TODO: replace with digest-pinned patched image before use
    image: nginx:PLACEHOLDER-REPLACE-WITH-DIGEST-PINNED-PATCHED-ALPINE
    container_name: php2shell-nginx
    ports: ["127.0.0.1:18080:80"]
    volumes:
      - ./webroot:/var/www/html
      - ./nginx.conf:/etc/nginx/conf.d/default.conf
    depends_on: [php]
EOF

echo ""
echo "Manual research fixture prepared."
echo "  1. Replace the placeholder images in docker-compose.yml with"
echo "     digest-pinned, patched PHP-FPM and nginx images."
echo "  2. Verify package versions fix CVE-2026-109618/109619/129289 (PHP)"
echo "     and CVE-2026-123007/123633 (nginx)."
echo "  3. Only then run: docker compose up -d"
echo "  4. HTTP: http://127.0.0.1:18080"
echo "  5. FCGI: 127.0.0.1:9000"
echo ""
echo "Offline analysis only; do not point this lab at production systems."
