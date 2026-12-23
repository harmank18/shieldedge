#!/usr/bin/env bash
# ==============================================================================
# ShieldEdge at home: start the family phone page and the home Wi-Fi watch at boot.
#
#   sudo ./scripts/install_home_service.sh            # install and start
#   sudo ./scripts/install_home_service.sh --remove   # stop and remove
#   DRY_RUN=1 ./scripts/install_home_service.sh       # only print what would be installed
#
# What it does (run once, on the Pi, after scripts/setup_pi.sh):
#   1. finds the network interface of the default route (usually wlan0 or eth0); override with IFACE=...
#   2. creates /etc/shieldedge/family.env with a random 6-digit household PIN (kept if it exists,
#      readable by root only; passed as SHIELDEDGE_PIN so it never shows in the process list)
#   3. installs and starts systemd unit shieldedge-family.service (restarts on failure). It runs as the
#      normal user; only this service gets packet-capture rights (AmbientCapabilities), and tcpdump
#      itself is not changed system-wide
# Learn the network baseline first for fewer false alarms:
#   sudo timeout 600 tcpdump -i wlan0 -w normal.pcap && venv/bin/python shieldedge.py --learn-baseline normal.pcap
# ==============================================================================
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UNIT=/etc/systemd/system/shieldedge-family.service
ENV_DIR=/etc/shieldedge
ENV_FILE=$ENV_DIR/family.env
RUN_USER="${SUDO_USER:-$(id -un)}"
DRY_RUN="${DRY_RUN:-0}"
PORT="${PORT:-8090}"
EXTRA_ARGS="${EXTRA_ARGS:-}"   # for example EXTRA_ARGS="--shield" (scam shield on DNS port 53) or "--shield --beacons"

if [[ "${1:-}" == "--remove" ]]; then
  [[ "$DRY_RUN" == "1" ]] && { echo "would stop and remove $UNIT"; exit 0; }
  systemctl disable --now shieldedge-family.service 2>/dev/null || true
  rm -f "$UNIT"
  systemctl daemon-reload
  echo "Removed shieldedge-family.service (household PIN kept in $ENV_FILE)."
  exit 0
fi

IFACE="${IFACE:-$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')}"
if [[ -z "$IFACE" ]]; then
  echo "Could not find the home network interface; run again with IFACE=wlan0 (see: ip link)." >&2
  exit 1
fi

unit_text() {
  cat <<EOF
[Unit]
Description=ShieldEdge family phone check and home Wi-Fi watch
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$RUN_USER
WorkingDirectory=$REPO
EnvironmentFile=$ENV_FILE
ExecStart=$REPO/venv/bin/python $REPO/shieldedge.py --family --live $IFACE --port $PORT $EXTRA_ARGS
Restart=on-failure
RestartSec=10
# capture rights and ports 53/80 (scam shield, block page) for this service only
# (NoNewPrivileges would block setcap file capabilities)
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full

[Install]
WantedBy=multi-user.target
EOF
}

if [[ "$DRY_RUN" == "1" ]]; then
  echo "# interface: $IFACE   user: $RUN_USER   port: $PORT"
  echo "# would write $ENV_FILE (SHIELDEDGE_PIN=<6 digits>, mode 600) and $UNIT:"
  unit_text
  exit 0
fi

if [[ $EUID -ne 0 ]]; then
  echo "Run with sudo (it writes $UNIT and $ENV_FILE)." >&2
  exit 1
fi
[[ -x "$REPO/venv/bin/python" ]] || { echo "No venv found: run ./scripts/setup_pi.sh first." >&2; exit 1; }

mkdir -p "$ENV_DIR"
if [[ ! -s "$ENV_FILE" ]]; then
  PIN="$(python3 -c 'import secrets; print(f"{secrets.randbelow(10**6):06d}")')"
  umask 077
  printf 'SHIELDEDGE_PIN=%s\n' "$PIN" > "$ENV_FILE"
fi
chmod 600 "$ENV_FILE"
PIN="$(sed -n 's/^SHIELDEDGE_PIN=//p' "$ENV_FILE")"

command -v tcpdump >/dev/null || { echo "tcpdump missing: sudo apt install tcpdump" >&2; exit 1; }

unit_text > "$UNIT"
systemctl daemon-reload
systemctl enable --now shieldedge-family.service

ADDR="$(hostname -I 2>/dev/null | awk '{print $1}')"
echo
echo "ShieldEdge is running and will start on every boot."
echo "  Family page:   http://${ADDR:-<this device>}:$PORT   (phones on the same Wi-Fi)"
echo "  Household PIN: $PIN   (stored in $ENV_FILE)"
echo "  Watching:      $IFACE"
echo "  Logs:          journalctl -u shieldedge-family -f"
