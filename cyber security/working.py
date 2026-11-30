import socket
import threading
import time
import hashlib
import hmac
import secrets
import json
import urllib.parse
from http.server import HTTPServer, BaseHTTPRequestHandler

# --- CONFIGURATION ---
VPN_SERVER_HOST = "127.0.0.1"
VPN_SERVER_PORT = 51820  # Standard WireGuard UDP port
WEB_DASHBOARD_PORT = 8080
print(" VPN project started successfully")

# --- SHARED STATE FOR LIVE PRESENTATION DASHBOARD ---
state = {
    "tunnel_active": False,
    "client_virtual_ip": "10.0.0.2",
    "server_virtual_ip": "10.0.0.1",
    "client_public_key": "",
    "server_public_key": "",
    "session_key_hex": "",
    "handshake_time": "Not Connected",
    "bytes_sent": 0,
    "bytes_received": 0,
    "packet_logs": []
}

# --- CRYPTOGRAPHIC ENGINE (Simulates ChaCha20-Poly1305 / XOR-Stream + HMAC) ---
class VPNCrypto:
    def __init__(self):
        self.private_key = secrets.token_bytes(32)
        self.public_key = hashlib.sha256(self.private_key).hexdigest()[:32]
        self.session_key = None

    def derive_shared_session(self, peer_public_key: str):
        material = (self.public_key + peer_public_key).encode()
        # Sort keys so both client and server derive the exact same session secret
        ordered = "".join(sorted([self.public_key, peer_public_key])).encode()
        self.session_key = hashlib.sha256(ordered).digest()
        return self.session_key.hex()[:32]

    def encrypt_packet(self, plaintext: str) -> bytes:
        nonce = secrets.token_bytes(8)
        keystream = hashlib.pbkdf2_hmac('sha256', self.session_key, nonce, 1000, dklen=len(plaintext.encode()))
        ciphertext = bytes(a ^ b for a, b in zip(plaintext.encode(), keystream))
        mac = hmac.new(self.session_key, nonce + ciphertext, hashlib.sha256).digest()[:16]
        return nonce + mac + ciphertext

    def decrypt_packet(self, packet: bytes) -> str:
        nonce = packet[:8]
        mac = packet[8:24]
        ciphertext = packet[24:]
        expected_mac = hmac.new(self.session_key, nonce + ciphertext, hashlib.sha256).digest()[:16]
        if not hmac.compare_digest(mac, expected_mac):
            raise ValueError("Integrity Check Failed! Packet Tampered.")
        keystream = hashlib.pbkdf2_hmac('sha256', self.session_key, nonce, 1000, dklen=len(ciphertext))
        plaintext = bytes(a ^ b for a, b in zip(ciphertext, keystream))
        return plaintext.decode()

server_crypto = VPNCrypto()
client_crypto = VPNCrypto()

# --- VPN SERVER THREAD (UDP LISTENER ON PORT 51820) ---
def run_vpn_server():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((VPN_SERVER_HOST, VPN_SERVER_PORT))
    print(f"[VPN Server] Listening on {VPN_SERVER_HOST}:{VPN_SERVER_PORT} (Virtual IP: {state['server_virtual_ip']})")

    while True:
        data, addr = sock.recvfrom(4096)
        if data.startswith(b"HANDSHAKE:"):
            client_pub = data.decode().split(":")[1]
            server_crypto.derive_shared_session(client_pub)
            reply = f"HANDSHAKE_ACK:{server_crypto.public_key}".encode()
            sock.sendto(reply, addr)
        else:
            try:
                decrypted_msg = server_crypto.decrypt_packet(data)
                state["bytes_received"] += len(data)
                ack_msg = f"ACK from {state['server_virtual_ip']} -> Received '{decrypted_msg}'"
                encrypted_ack = server_crypto.encrypt_packet(ack_msg)
                sock.sendto(encrypted_ack, addr)
            except Exception as e:
                print(f"[VPN Server] Error: {e}")

# --- VPN CLIENT ACTIONS ---
def establish_vpn_tunnel():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.0)
    handshake_req = f"HANDSHAKE:{client_crypto.public_key}".encode()
    sock.sendto(handshake_req, (VPN_SERVER_HOST, VPN_SERVER_PORT))
    resp, _ = sock.recvfrom(4096)
    server_pub = resp.decode().split(":")[1]
    session_hex = client_crypto.derive_shared_session(server_pub)

    state["tunnel_active"] = True
    state["client_public_key"] = client_crypto.public_key
    state["server_public_key"] = server_pub
    state["session_key_hex"] = session_hex
    state["handshake_time"] = time.strftime("%H:%M:%S")
    sock.close()

def transmit_message(message: str, use_vpn: bool):
    timestamp = time.strftime("%H:%M:%S")
    if not use_vpn:
        # Unencrypted public network transmission
        raw_bytes = message.encode()
        state["packet_logs"].insert(0, {
            "time": timestamp,
            "mode": "NO VPN (Unencrypted HTTP/UDP)",
            "src": "192.168.1.20 (Public Wi-Fi)",
            "dst": "192.168.1.10:80",
            "sniffer_view": message,
            "server_view": message,
            "status": "EXPOSED! Plaintext visible to attackers."
        })
    else:
        if not state["tunnel_active"]:
            establish_vpn_tunnel()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(2.0)
        encrypted_blob = client_crypto.encrypt_packet(message)
        state["bytes_sent"] += len(encrypted_blob)
        sock.sendto(encrypted_blob, (VPN_SERVER_HOST, VPN_SERVER_PORT))
        ack_blob, _ = sock.recvfrom(4096)
        decrypted_ack = client_crypto.decrypt_packet(ack_blob)
        sock.close()

        state["packet_logs"].insert(0, {
            "time": timestamp,
            "mode": "VPN TUNNEL ACTIVE (Encrypted UDP 51820)",
            "src": f"{state['client_virtual_ip']} -> 192.168.1.20",
            "dst": f"192.168.1.10:51820 -> {state['server_virtual_ip']}",
            "sniffer_view": encrypted_blob.hex()[:64] + "...",
            "server_view": f"{message}  |  [{decrypted_ack}]",
            "status": "SECURE! Encrypted & HMAC Authenticated."
        })

