#!/bin/sh
set -eu
umask 077
cd "$(dirname "$0")"
make build >&2
exec ./dist/aof "$@"
