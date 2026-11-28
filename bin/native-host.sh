#!/usr/bin/env sh
exec node "$(dirname "$0")/cli.mjs" native-host "$@"
