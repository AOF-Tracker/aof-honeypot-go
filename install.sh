#!/bin/sh
# Installs the AOF honeypot as a systemd service.
#
#   curl -fsSL https://aoftracker.org/install.sh | sudo sh -s -- --key aof_...
#
#   --key KEY          install key from https://aoftracker.org/honeypot
#   --domain A,B       hostnames that point here, for Let's Encrypt certificates
#   --exclude CIDR,..  your own monitors and scanners, never reported
#   --shadow, --live   detect locally and send nothing, or report (the default)
#   --http-port N      default 80
#   --https-port N     default 443
#   --uninstall        remove the service, its settings and its data
#
# Run it again to upgrade or to change an option. Options you leave out keep
# their current value.
set -eu
umask 077

VERSION=@VERSION@
SHA256_amd64=@SHA256_amd64@
SHA256_arm64=@SHA256_arm64@
DOWNLOAD="${AOF_DOWNLOAD_URL:-https://github.com/AOF-Tracker/aof-honeypot-go/releases/download/$VERSION}"
API="${AOF_API_URL:-https://aoftracker.org/api/v1}"

NAME=aof-honeypot
BIN=/usr/local/bin/$NAME
CONF=/etc/$NAME
STATE=/var/lib/$NAME
UNIT=/etc/systemd/system/$NAME.service

say() { printf '%s\n' "$*"; }
fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "$1 is required. Install it and run this again."; }
random() { od -An -N32 -tx1 /dev/urandom | tr -d ' \n'; }
setting() { [ ! -f "$CONF/env" ] || sed -n "s/^$1=//p" "$CONF/env"; }

uninstall() {
  systemctl disable --now $NAME >/dev/null 2>&1 || true
  rm -f "$UNIT" "$BIN" "$BIN.previous"
  rm -rf "$CONF" "$STATE" "/var/lib/private/$NAME"
  systemctl daemon-reload
  say "Removed. Delete this install's key at https://aoftracker.org/honeypot"
}

port_free() {
  ! ss -Hltnp "sport = :$1" 2>/dev/null | grep -v "\"$NAME\"" | grep -q .
}

main() {
  key='' domains='' exclude='' mode='' http='' https='' remove=''
  while [ $# -gt 0 ]; do
    case "$1" in
      --shadow|--live) mode=${1#--}; shift; continue ;;
      --uninstall) remove=1; shift; continue ;;
      --help|-h) say "See https://github.com/AOF-Tracker/aof-honeypot-go#install"; exit 0 ;;
      --key|--domain|--exclude|--http-port|--https-port) [ $# -ge 2 ] || fail "$1 needs a value" ;;
      *) fail "unknown option $1" ;;
    esac
    case "$1" in
      --key) key=$2 ;;
      --domain) domains=$2 ;;
      --exclude) exclude=$2 ;;
      --http-port) http=$2 ;;
      --https-port) https=$2 ;;
    esac
    shift 2
  done

  [ "$(id -u)" = 0 ] || fail "run this as root, with sudo"
  [ "$(uname -s)" = Linux ] || fail "this installer supports Linux"
  [ -d /run/systemd/system ] || fail "systemd is required. For containers, see the Docker steps in the README."
  if [ -n "$remove" ]; then uninstall; exit 0; fi
  need curl; need sha256sum; need ss; need od
  case "$(uname -m)" in
    x86_64|amd64) arch=amd64 sum=$SHA256_amd64 ;;
    aarch64|arm64) arch=arm64 sum=$SHA256_arm64 ;;
    *) fail "unsupported processor $(uname -m)" ;;
  esac

  key=${key:-$(setting AOF_API_KEY)}
  domains=${domains:-$(setting AOF_DOMAINS)}
  exclude=${exclude:-$(setting AOF_EXCLUDE_CIDRS)}
  http=${http:-$(setting AOF_ADDR | sed 's/.*://')}; http=${http:-80}
  https=${https:-$(setting AOF_TLS_ADDR | sed 's/.*://')}; https=${https:-443}
  mode=${mode:-$(setting AOF_MODE)}; mode=${mode:-live}
  case "${key#aof_}" in *[!a-fA-F0-9]*|"$key") key='' ;; esac
  [ ${#key} = 68 ] || fail "pass --key with the install key from https://aoftracker.org/honeypot"
  for value in "$http" "$https"; do
    case "$value" in ''|*[!0-9]*|??????*) fail "ports must be numbers" ;; esac
  done
  case "$domains" in *[!A-Za-z0-9.,-]*) fail "--domain takes hostnames separated by commas" ;; esac
  case "$exclude" in *[!A-Fa-f0-9.:/,]*) fail "--exclude takes networks such as 192.0.2.0/24, separated by commas" ;; esac

  # Check everything that can fail before changing anything.
  for value in "$http" "$https"; do
    port_free "$value" || fail "port $value is already in use. Stop that service, or choose others with --http-port and --https-port."
  done
  say "Checking the install key"
  code=$(printf 'header = "Authorization: Bearer %s"\n' "$key" |
    curl -sS -o /dev/null -w '%{http_code}' --max-time 20 -X POST -K - "$API/installs/check") || fail "cannot reach $API"
  case "$code" in
    200) ;;
    401) fail "this key is not active. Create an install at https://aoftracker.org/honeypot" ;;
    *) fail "AOF Tracker answered HTTP $code. Try again in a minute." ;;
  esac

  temp=$(mktemp -d)
  trap 'rm -rf "$temp"' EXIT
  trap 'exit 1' INT TERM
  say "Downloading $NAME $VERSION for $arch"
  curl -fsSL --max-time 300 -o "$temp/aof" "$DOWNLOAD/aof-linux-$arch" || fail "download failed"
  printf '%s  %s\n' "$sum" "$temp/aof" | sha256sum -c - >/dev/null 2>&1 || fail "the download does not match its published checksum. Nothing was installed."

  install -d -m 0700 "$CONF"
  secret=$(setting AOF_SECRET); sensor=$(setting AOF_SENSOR_SECRET)
  [ ! -f "$CONF/env" ] || cp -p "$CONF/env" "$temp/env.old"
  [ ! -f "$UNIT" ] || cp -p "$UNIT" "$temp/unit.old"
  cat > "$temp/env" <<EOF
AOF_API_KEY=$key
AOF_SECRET=${secret:-$(random)}
AOF_SENSOR_SECRET=${sensor:-$(random)}
AOF_MODE=$mode
AOF_DOMAINS=$domains
AOF_EXCLUDE_CIDRS=$exclude
AOF_ADDR=:$http
AOF_TLS_ADDR=:$https
AOF_STATE_DIR=$STATE
EOF
  cat > "$temp/unit" <<EOF
[Unit]
Description=AOF honeypot
Documentation=https://github.com/AOF-Tracker/aof-honeypot-go
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$BIN
EnvironmentFile=$CONF/env
DynamicUser=yes
StateDirectory=$NAME
StateDirectoryMode=0700
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
MemoryMax=512M
TasksMax=256
LimitNOFILE=16384
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
  [ ! -f "$BIN" ] || cp -p "$BIN" "$BIN.previous"
  install -m 0600 "$temp/env" "$CONF/env"
  install -m 0644 "$temp/unit" "$UNIT"
  install -m 0755 "$temp/aof" "$BIN.new" && mv -f "$BIN.new" "$BIN"
  systemctl daemon-reload
  systemctl enable $NAME >/dev/null 2>&1
  systemctl restart $NAME || true

  ok=''
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    sleep 1
    if curl -s -o /dev/null --max-time 3 "http://127.0.0.1:$http/" && curl -sk -o /dev/null --max-time 3 "https://127.0.0.1:$https/"; then ok=1; break; fi
  done
  if [ -z "$ok" ]; then
    journalctl -u $NAME -n 15 --no-pager -o cat >&2 || true
    if [ -f "$temp/env.old" ] && [ -f "$temp/unit.old" ] && [ -f "$BIN.previous" ]; then
      install -m 0600 "$temp/env.old" "$CONF/env"
      install -m 0644 "$temp/unit.old" "$UNIT"
      mv -f "$BIN.previous" "$BIN"
      systemctl daemon-reload
      systemctl restart $NAME || true
      fail "the new version did not start, so the previous one is back"
    fi
    uninstall >/dev/null
    fail "the service did not start, so it was removed"
  fi
  rm -f "$BIN.previous"

  say ""
  if [ "$mode" = shadow ]; then
    say "The honeypot is running in shadow mode. Nothing is sent."
  else
    say "The honeypot is running. Alerts and framework fingerprints go to AOF Tracker."
  fi
  say "  Ports     $http (HTTP), $https (HTTPS)"
  if [ -n "$domains" ]; then say "  Domains   $domains. Certificates arrive on the first visit, once DNS points here."; fi
  say "  Events    journalctl -u $NAME -f"
  say "  Remove    curl -fsSL https://aoftracker.org/install.sh | sudo sh -s -- --uninstall"
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
    say "  Firewall  ufw is on. Open the ports with: sudo ufw allow $http,$https/tcp"
  elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    say "  Firewall  firewalld is on. Open the ports with: sudo firewall-cmd --permanent --add-port=$http/tcp --add-port=$https/tcp && sudo firewall-cmd --reload"
  fi
  say "  Also open both ports in your cloud provider's firewall. Don't run this on a server that hosts anything else."
}

main "$@"
