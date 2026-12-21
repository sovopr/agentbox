#!/bin/sh
# Stop on command errors or unset variables.
set -eu
# Build relative to the repo even when setup is called from another directory.
cd "$(dirname "$0")"

# A Docker CLI alone is insufficient. The current user must be able to reach the engine.
if ! command -v docker >/dev/null || ! docker info >/dev/null; then
    echo 'AgentBox needs a running Docker Engine accessible to the current user.' >&2
    exit 1
fi

# The host runner needs Python and PyYAML. Only install packages when either is missing.
if ! command -v python3 >/dev/null || ! python3 -c 'import yaml' >/dev/null 2>&1; then
    # Setup may install dependencies, but it must never wait for package or sudo prompts.
    export DEBIAN_FRONTEND=noninteractive
    if [ "$(id -u)" = 0 ]; then
        apt-get update
        apt-get install -y python3 python3-yaml
    else
        sudo -n apt-get update
        sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y python3 python3-yaml
    fi
fi
# Fail during setup if the Python interpreter still cannot import the policy parser.
python3 -c 'import yaml'
# Build and tag the local worker image now so an offline run can use --pull never.
docker build --pull -f Dockerfile -t agentbox-worker:local .
