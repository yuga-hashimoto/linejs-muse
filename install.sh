#!/bin/sh
# Install the pinned LINEJS CLI locally for Muse. No global install.
set -eu
umask 077

DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
mkdir -p "$DIR/app"

if [ -f "$DIR/app-lock/package.json" ] && [ -f "$DIR/app-lock/package-lock.json" ]; then
  cp "$DIR/app-lock/package.json" "$DIR/app/package.json"
  cp "$DIR/app-lock/package-lock.json" "$DIR/app/package-lock.json"
  cd "$DIR/app"
  npm ci --ignore-scripts
else
  cd "$DIR/app"
  if [ ! -f package.json ]; then
    printf '{"name":"linejs-cli-host","private":true,"version":"0.0.0"}\n' > package.json
  fi
  npm install --ignore-scripts --save-exact @evex-dev/linejs-cli@0.1.6
fi

"$DIR/bin/line" --version
