#!/usr/bin/env bash
# ==============================================================================
# Make the Raspberry Pi the home Wi-Fi access point, so ShieldEdge sees every device's traffic.
#
# The Pi is connected to the home router by Ethernet (eth0) and creates its own Wi-Fi network
# (default name "ShieldEdge-Home") on wlan0 with NetworkManager's shared mode (DHCP + NAT built in).
# Phones, the TV and cameras join this network instead of the router's Wi-Fi; their traffic then
# passes through the Pi, and `--live wlan0` sees all of it, including connections to the internet.
#
#   sudo ./scripts/setup_access_point.sh                    # create and start the access point
#   sudo SSID=MyHome-Safe ./scripts/setup_access_point.sh    # choose the network name
#   sudo SHIELD=1 ./scripts/setup_access_point.sh            # also hand out ShieldEdge as the DNS server (scam shield)
#   sudo ./scripts/setup_access_point.sh --remove           # remove it again
#   DRY_RUN=1 ./scripts/setup_access_point.sh               # print the commands only
#
# Needs NetworkManager (default on Raspberry Pi OS Bookworm and Ubuntu). The Wi-Fi password is
# generated (or taken from PASSWORD=...) and printed once; it is stored by NetworkManager.
# Trade-offs: the home now has a second network (double NAT is fine for browsing and video calls),
# and the Pi's built-in Wi-Fi is slower than a good router for many devices.
# ==============================================================================
set -euo pipefail

SSID="${SSID:-ShieldEdge-Home}"
IFACE="${IFACE:-wlan0}"
UPLINK="${UPLINK:-eth0}"
CON="shieldedge-ap"
DRY_RUN="${DRY_RUN:-0}"
SHIELD="${SHIELD:-0}"
# The shared Wi-Fi's own DNS server would hold port 53, so with the shield it only hands out addresses.
# 0.0.0.0 means "this device" to dnsmasq.
DNS_CONF=/etc/NetworkManager/dnsmasq-shared.d/shieldedge.conf

run() {
  if [[ "$DRY_RUN" == "1" ]]; then printf '%q ' "$@"; echo; else "$@"; fi
}

if [[ "${1:-}" == "--remove" ]]; then
  run nmcli connection down "$CON" || true
  run nmcli connection delete "$CON"
  run rm -f "$DNS_CONF"
  echo "Access point removed. Move devices back to the router's Wi-Fi."
  exit 0
fi

if [[ "$DRY_RUN" != "1" ]]; then
  [[ $EUID -eq 0 ]] || { echo "Run with sudo." >&2; exit 1; }
  command -v nmcli >/dev/null || { echo "NetworkManager (nmcli) is required." >&2; exit 1; }
  ip link show "$UPLINK" >/dev/null 2>&1 || { echo "No $UPLINK: connect the Pi to the router by cable (or set UPLINK=)." >&2; exit 1; }
  ip route show default | grep -q "dev $UPLINK" || { echo "The internet route is not via $UPLINK; plug in the cable first." >&2; exit 1; }
fi

PASSWORD="${PASSWORD:-$(python3 -c 'import secrets,string; a=string.ascii_letters+string.digits; print("".join(secrets.choice(a) for _ in range(14)))')}"
if [[ ${#PASSWORD} -lt 8 ]]; then echo "PASSWORD must have at least 8 characters." >&2; exit 1; fi

run nmcli connection add type wifi ifname "$IFACE" con-name "$CON" autoconnect yes ssid "$SSID" \
  802-11-wireless.mode ap 802-11-wireless.band bg ipv4.method shared ipv6.method disabled \
  wifi-sec.key-mgmt wpa-psk wifi-sec.psk "$PASSWORD"
if [[ "$SHIELD" == "1" ]]; then
  run mkdir -p "$(dirname "$DNS_CONF")"
  run bash -c "printf 'port=0\\ndhcp-option=option:dns-server,0.0.0.0\\n' > $DNS_CONF"
else
  run rm -f "$DNS_CONF"
fi
run nmcli connection up "$CON"

echo
echo "Wi-Fi network: $SSID"
[[ "$DRY_RUN" == "1" ]] || echo "Password:      $PASSWORD   (write it down; it is not shown again)"
echo "Next: move the family's phones, TV and cameras to this network, then run ShieldEdge on $IFACE:"
if [[ "$SHIELD" == "1" ]]; then
  echo "  sudo IFACE=$IFACE EXTRA_ARGS=--shield ./scripts/install_home_service.sh"
  echo "Until that is running, devices on $SSID cannot open websites: ShieldEdge is their DNS server."
else
  echo "  sudo IFACE=$IFACE ./scripts/install_home_service.sh"
fi
