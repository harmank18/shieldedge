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

## 4. On each family phone
Join the home Wi-Fi, open the address, enter the PIN once, and choose **Add to Home screen**. For **Share → ShieldEdge** on Android, follow the HTTPS steps in [FAMILY_CHECK.md](FAMILY_CHECK.md).

## Good to know
- The Pi needs to see the traffic. Plugged into the router by cable or on the Wi-Fi, it sees its own traffic and broadcast traffic, which includes most scans across the home network. Seeing *all* traffic between other devices and the internet needs the Pi to be the router or access point, or a router with port mirroring. That is a planned upgrade; for the demo, the Pi itself or a laptop next to it is the scanned or scanning device.
- Nothing is sent outside the house. Logs keep only hashes: `venv/bin/python shieldedge.py --alerts`.
- Service logs: `journalctl -u shieldedge-family -f`. Restart: `sudo systemctl restart shieldedge-family`.
