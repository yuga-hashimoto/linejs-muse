#!/bin/sh
# Install the pinned LINEJS CLI locally for Muse. No global install.
set -eu
DIR="$(dirname "$0")"
mkdir -p "$DIR/app"
cd "$DIR/app"
if [ ! -f package.json ]; then
  printf '{"name":"linejs-cli-host","private":true,"version":"0.0.0"}\n' > package.json
fi
npm install --ignore-scripts --save-exact @evex-dev/linejs-cli@0.1.6
"$DIR/bin/line" --version
