# Setting up ShieldEdge at home (Raspberry Pi 5)

This takes about 30 minutes, once. After that the Pi starts ShieldEdge every time it is switched on, and the family only ever uses their phones.

## 1. Prepare the Pi
```bash
git clone https://github.com/harmank18/shieldedge.git && cd shieldedge
./scripts/setup_pi.sh                 # packages, Python, the Llama runner (about 20 min)
```
Copy the Llama program from the laptop if you want English Llama explanations on the dashboard: `scripts/copy_to_pi.sh`. The family page does not need it.

## 2. Teach it what is normal at home (10 minutes; 1–2 hours if you will use --beacons)
Do this on an ordinary evening, with phones, the TV and laptops in normal use:
```bash
sudo timeout 600 tcpdump -i wlan0 -w normal.pcap
venv/bin/python shieldedge.py --learn-baseline normal.pcap
rm normal.pcap                        # the capture holds private traffic; only statistics are kept
```

## 3. Start it on every boot
```bash
sudo ./scripts/install_home_service.sh
# to also alert on new "calling home" patterns (experimental):
sudo EXTRA_ARGS="--beacons" ./scripts/install_home_service.sh
```
It prints the address of the family page and the household PIN. Check what it would install first with `DRY_RUN=1 ./scripts/install_home_service.sh`, and remove it with `sudo ./scripts/install_home_service.sh --remove`.

## 3b. Turn on the scam shield (recommended)
People tap scam links straight from SMS and WhatsApp. With the shield, the Pi answers the home's DNS and **blocks scam domains before the page opens**, on every phone, TV and laptop, with no app and no copy-paste:
```bash
sudo EXTRA_ARGS="--shield" ./scripts/install_home_service.sh
```
Then, in the router's settings (usually http://192.168.1.1 → LAN/DHCP), set the **DNS server** handed to devices to the Pi's address and reconnect the phones. With the access-point setup below (`SHIELD=1`) this is automatic. Normal lookups are passed on to the router as before; scam domains get the Pi's own address, so the scam site never loads (plain http links show a "Blocked by ShieldEdge" page in English and Hindi), and the family page shows it on every phone. If a genuine site is ever blocked, tap **This is a genuine website** twice on its card. Phones with Android **Private DNS** turned on bypass the shield: set it to "Off" or "Automatic" on family phones.

## 4. On each family phone
Join the home Wi-Fi, open the address, enter the PIN once, and choose **Add to Home screen**. For **Share → ShieldEdge** on Android, follow the HTTPS steps in [FAMILY_CHECK.md](FAMILY_CHECK.md).

## Optional: let ShieldEdge see every device (Pi as the home Wi-Fi)
As an ordinary device on the Wi-Fi, the Pi sees its own traffic and broadcasts. It catches a device that scans the home network, because the Pi is one of the targets, but not another device's traffic to the internet (for example a camera calling home, the `--beacons` case).

| Option | Sees everything? | Effort | Verdict |
|---|---|---|---|
| Pi as an ordinary Wi-Fi client (default) | No: its own traffic, broadcasts and scans that reach it | none | fine for scan alerts and the phone page |
| **Pi as the Wi-Fi access point** (cable to the router, its own Wi-Fi network) | **Yes**, for every device that joins it | 5 minutes, `scripts/setup_access_point.sh` | **recommended** when you want whole-home monitoring |
| Router port mirroring | Yes | needs a router that supports it (rare at home) | use it if the router has it |
| ARP spoofing / interception | Yes | — | **not used:** it is an attack technique and can break the network |

```bash
# Pi connected to the router by Ethernet
sudo ./scripts/setup_access_point.sh                 # creates "ShieldEdge-Home" (prints the password once)
# move phones, TV and cameras to ShieldEdge-Home, then learn the baseline on wlan0 and start the service:
sudo timeout 600 tcpdump -i wlan0 -w normal.pcap && venv/bin/python shieldedge.py --learn-baseline normal.pcap
sudo IFACE=wlan0 ./scripts/install_home_service.sh
# with the scam shield, use these two instead:
#   sudo SHIELD=1 ./scripts/setup_access_point.sh
#   sudo IFACE=wlan0 EXTRA_ARGS="--shield" ./scripts/install_home_service.sh
```
Trade-offs: the home now has a second network behind the router (double NAT is fine for browsing, video and UPI apps), and the Pi's built-in Wi-Fi (2.4 GHz in this setup) is slower than a good router when many devices stream at once. `sudo ./scripts/setup_access_point.sh --remove` undoes it.

## Good to know
- Nothing is sent outside the house. Logs keep only hashes: `venv/bin/python shieldedge.py --alerts`.
- Service logs: `journalctl -u shieldedge-family -f`. Restart: `sudo systemctl restart shieldedge-family`.
