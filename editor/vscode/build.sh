#!/bin/sh
# Builds qryptex.vsix. Install it in VS Code with "Extensions: Install from VSIX...".
set -e; cd "$(dirname "$0")"; mkdir -p lib; cp ../../docs/clients.js ../../docs/qryptex.js ../../docs/lint.js ../../docs/js-yaml.min.js lib/; cp ../../LICENSE LICENSE
npx --yes @vscode/vsce@3 package --no-dependencies --out qryptex.vsix
