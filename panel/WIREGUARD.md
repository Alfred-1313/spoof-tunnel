# WireGuard in the Spoof Panel

1. Run this fork's `panel/install.sh` on **both** servers. It installs `wireguard-tools` locally and preserves an existing panel's login, port, and web path when upgrading.
2. Configure a working **Remote** Spoof tunnel on the outside server and a matching **Local** Spoof tunnel on the Iran server. The Iran Local listener must be `127.0.0.1:5000` or another loopback port. Its Remote Server IP must equal the outside panel's IP.
3. Open **WireGuard** on the outside panel, select the Remote Spoof tunnel, choose an unused `wgN` interface, distinct IPv4 addresses in one subnet, and an unused UDP listen port. Create the pairing link.
4. Open **WireGuard** on the Iran panel, select the Local Spoof tunnel, paste the pairing link, and click **Pair and start WireGuard** within 10 minutes. The Iran panel contacts the outside panel directly for a one-time exchange of public keys. Each host generates and keeps its own private key in `/etc/wireguard/wgN.conf` with mode `0600`.
5. Check the handshake and byte counters under **Connections**. On the Iran panel, select the paired interface and add a public TCP port, such as `55936`, optionally choosing a different target TCP port. The panel creates a socket proxy that forwards traffic to the outside server through that WireGuard interface. Configure clients to connect to the Iran public IP and public port.

For another Iran server, create a separate Remote Spoof tunnel and WireGuard interface on the outside server, and a matching Local Spoof tunnel on that Iran server. Give each pair its own IPv4 subnet and UDP listen port. Repeat pairing from each Iran panel. Each public TCP port can be assigned once per Iran public IP.

The panel refuses to replace a manually configured `/etc/wireguard/wgN.conf` or an existing systemd unit with the same generated name. The pairing link contains a temporary secret and should be handled like a password until it expires. The public TCP port feature uses `systemd-socket-proxyd` and supports TCP only. Panel URLs must be reachable between servers during pairing.
