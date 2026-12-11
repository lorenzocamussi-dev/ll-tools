#!/usr/bin/env python3
"""Send the ccmail pairing to L.L Bridge on Leonardo's iPhone, locked to the phone's own key.

    python3 send_ccmail_key.py <bridge code ll-ios-...> [pairing file]

Reads the newest "pubkey" message the app posted on "<code>-up" (sent when he taps "Collega cccodroid"),
makes an X25519 key, derives AES key = HKDF-SHA256(shared, salt none, info "llbridge-ccmail-v1"), seals
the pairing string "ccm1:<topic>:<secret>" with AES-256-GCM and posts "<my pub>.<nonce|ct|tag>" (base64url)
to "<code>" with title "ccmail-key". Only that phone can open it. Never prints the pairing.
Pairing file default: ~/.config/ccmail/pairing.json (restored by llmem.py restore).
"""
import base64, json, os, sys, urllib.request

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HOST = "https://ntfy.envs.net"


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s: str) -> bytes:
    s = s.strip()
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def pairing_string(path: str) -> str:
    data = json.load(open(os.path.expanduser(path)))
    if isinstance(data, dict):
        for k in ("pairing", "pairing_string", "string"):
            if isinstance(data.get(k), str) and data[k].startswith("ccm1:"):
                return data[k]
        topic, secret = data.get("topic"), data.get("secret")
        if topic and secret:
            return f"ccm1:{topic}:{secret}"
    raise SystemExit("could not read a pairing from " + path)


def main() -> None:
    code = sys.argv[1]
    pf = sys.argv[2] if len(sys.argv) > 2 else "~/.config/ccmail/pairing.json"
    pairing = pairing_string(pf).encode()
    raw = urllib.request.urlopen(f"{HOST}/{code}-up/json?poll=1&since=1h", timeout=20).read().decode()
    keys = [json.loads(l)["message"] for l in raw.splitlines() if l.strip() and json.loads(l).get("title") == "pubkey"]
    if not keys:
        raise SystemExit("no pubkey from the phone in the last hour: ask Leonardo to tap 'Collega cccodroid'")
    phone = X25519PublicKey.from_public_bytes(unb64u(keys[-1]))
    me = X25519PrivateKey.generate()
    key = HKDF(hashes.SHA256(), 32, salt=None, info=b"llbridge-ccmail-v1").derive(me.exchange(phone))
    nonce = os.urandom(12)
    sealed = nonce + AESGCM(key).encrypt(nonce, pairing, None)
    mine = me.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    req = urllib.request.Request(f"{HOST}/{code}", data=f"{b64u(mine)}.{b64u(sealed)}".encode(),
                                 headers={"Title": "ccmail-key"}, method="POST")
    print("sent, HTTP", urllib.request.urlopen(req, timeout=20).status)


if __name__ == "__main__":
    main()
