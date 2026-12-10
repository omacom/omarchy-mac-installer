#!/bin/bash
set -euo pipefail

directory="$(cd "$(dirname "$0")" && pwd -P)"
exec python3 -I "$directory/developer_dmg.py" "$@"
