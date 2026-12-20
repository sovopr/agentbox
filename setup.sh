#!/bin/sh
set -eu
cd "$(dirname "$0")"

if ! command -v docker >/dev/null || ! docker info >/dev/null; then
    echo 'AgentBox needs a running Docker Engine accessible to the current user.' >&2
    exit 1
fi

if ! command -v python3 >/dev/null || ! python3 -c 'import yaml' >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    if [ "$(id -u)" = 0 ]; then
        apt-get update
        apt-get install -y python3 python3-yaml
    else
        sudo -n apt-get update
        sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y python3 python3-yaml
    fi
fi
python3 -c 'import yaml'
docker build --pull -f Dockerfile -t agentbox-worker:local .
