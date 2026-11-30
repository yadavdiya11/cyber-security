# VPN Tunnel & Encryption Simulator

A single-file mini project that simulates a WireGuard-style VPN:

- UDP VPN server on port 51820 + client handshake
- Encrypted packets (stream cipher + HMAC integrity check)
- Live web dashboard: tunnel status, keys, traffic stats, packet log
- Side-by-side comparison of what an attacker sees **with** and **without** VPN
- "Simulate Tampering" button to show HMAC rejecting modified packets

## Run on Windows

1. Install Python 3.8+ from python.org (tick **Add Python to PATH**).
2. Double-click `run.bat` (or run `python vpn_simulator.py` in a terminal).
3. Browser opens at http://127.0.0.1:8080

No pip packages needed - standard library only.

## Demo flow for presentation

1. Click **Send WITHOUT VPN** - password is visible in plaintext.
2. Click **Establish VPN Handshake**.
3. Click **Send WITH VPN** - attacker sees only hex.
4. Click **Simulate Tampering** - packet is blocked by integrity check.

## Note

Educational simulation. The key exchange/cipher are simplified; do not use them to protect real data.
