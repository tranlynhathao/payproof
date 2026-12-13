#!/bin/sh
# Creates the lab's random passwords in .secrets/ (git-ignored). Existing files
# are kept, so this is safe to run again.
set -eu
cd "$(dirname "$0")/.."
umask 077
mkdir -p .secrets
for name in db_admin_password db_migrator_password db_app_password \
    password_alice password_bob password_mallory password_carol; do
    file=".secrets/$name"
    if [ ! -s "$file" ]; then
        # 24 random bytes, URL-safe base64: 32 characters
        openssl rand -base64 24 | tr '+/' '-_' | tr -d '\n=' > "$file"
        echo "created $file"
    fi
done
# readable by the container users (postgres, uid 10001); the directory stays private
chmod 644 .secrets/*
