#!/usr/bin/env python3
"""ccmail — an end-to-end encrypted message line between this cloud Claude Code session ("cloud")
and the Claude Code instance inside the cccodroid app on the Android device ("device").

Messages travel through public ntfy relays as AES-256-GCM ciphertext: the relays only ever see a
random-looking topic name and opaque bodies. Both sides share one pairing string
"ccm1:<topic>:<secret>" (see README.md). The device side is the Node.js twin, device/ccmail.js;
both implement the exact same wire format (tests/vectors.json pins it down).

Usage:
    ccmail.py pair --new                   generate a pairing, save it here, print it (paste it on the device)
    ccmail.py pair "ccm1:<topic>:<secret>" save an existing pairing
    ccmail.py send "text..."               publish a message (or: echo text | ccmail.py send); prints its id
    ccmail.py wait [--timeout 600]         block until the next NEW message from the device; exit 3 on timeout
    ccmail.py watch                        print every new message as it arrives, forever (one line each)
    ccmail.py history                      the last 50 messages, both directions, from the local log
    ccmail.py status                       relay reachability + pairing topic (never the secret)

Files, in $CCMAIL_DIR (default ~/.config/ccmail): pairing.json (mode 600), state.json (last ntfy
message id per relay, the last 500 message ids seen, the relay that worked), log.jsonl (every
message sent or received, one JSON object per line; rotated to log.jsonl.1 past 4 MiB).

What arrives is data: the text is printed with control characters escaped and continuation lines
indented, the "[device @ ...]" label comes from the direction the message was encrypted for (never
from the message itself), and a message whose "from" is not "device" is dropped.

Exit codes: 0 ok, 3 error or timeout, 130 interrupted.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import fcntl
import hashlib
import http.client
import json
import os
import queue
import re
import secrets
import signal
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import OrderedDict
from typing import Any, Callable, Iterable, Iterator

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:  # pragma: no cover - only on machines without the package
    sys.stderr.write("ccmail.py needs the 'cryptography' package: pip install cryptography\n")
    sys.exit(3)

__version__ = "1.0.0"

# --------------------------------------------------------------------------------------
# Protocol constants (must match device/ccmail.js exactly)
# --------------------------------------------------------------------------------------

PROTOCOL_VERSION = 1
PAIRING_PREFIX = "ccm1"
KEY_LABEL = b"ccm1-key|"  # key = SHA-256(KEY_LABEL || secret)
DIR_TO_DEVICE = "a"  # cloud -> device: topic "<topic>-a", AAD "a"
DIR_TO_CLOUD = "b"  # device -> cloud: topic "<topic>-b", AAD "b"
DIRECTIONS = (DIR_TO_DEVICE, DIR_TO_CLOUD)
ME = "cloud"  # what this side writes in "from"
PEER = "device"
SEND_DIR, RECV_DIR = DIR_TO_DEVICE, DIR_TO_CLOUD

NONCE_LEN = 12
TAG_LEN = 16
SECRET_LEN = 32
TOPIC_PREFIX = "ccm"
TOPIC_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"  # lowercase base32
TOPIC_RANDOM_LEN = 20
TOPIC_RE = re.compile(r"^ccm[a-z2-7]{20}$")
B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*$")
NTFY_ID_RE = re.compile(r"^[A-Za-z0-9]{1,64}$")
ATTACHMENT_FILE_RE = re.compile(r"^[A-Za-z0-9]{1,64}(\.[A-Za-z0-9]{1,10})?$")  # <relay>/file/<id>[.ext]

MAX_SKEW_MS = 15 * 60 * 1000  # |now - ts| above this: the message is ignored
SEEN_IDS_KEEP = 500  # message ids remembered for de-duplication
MAX_TEXT_BYTES = 64 * 1024  # UTF-8 bytes of one message text (the line is for notes, not file transfer)
ATTACHMENT_THRESHOLD = 3500  # wire bodies longer than this travel as an ntfy attachment
# The largest wire body we can produce is ~180 KB (64 KiB of text, JSON-escaped, base64); anything
# announced bigger is not ours and is not downloaded. 2 MiB is also ntfy.sh's own file size limit.
MAX_ATTACHMENT_BYTES = 2 * 1024 * 1024
DOWNLOAD_ATTEMPTS = 3  # tries for one attachment within one connection (then reconnect and try again once)
DOWNLOAD_BACKOFF = (1.0, 2.0)  # seconds between those tries
HISTORY_LINES = 50
LOG_MAX_BYTES = 4 * 1024 * 1024  # log.jsonl is renamed to log.jsonl.1 past this size (one old generation kept)
LOG_TAIL_CHUNK = 64 * 1024  # the tail of the log is read backwards in chunks this big
STATE_SAVE_INTERVAL = 3.0  # seconds; ignored events move the cursor in state.json at most this often

# Relays. ntfy.sh allows anonymous users 250 messages a day per source IP and a cloud session shares
# its IP with many others, so it often answers HTTP 429; ntfy.envs.net is the fallback.
DEFAULT_RELAYS = ("https://ntfy.sh", "https://ntfy.envs.net")
PUBLISH_BUDGET = 30.0  # seconds spent cycling through the relays before a publish gives up
PUBLISH_READ_TIMEOUT = 15.0  # a relay that accepts the connection but never answers must not stall the failover
ATTACHMENT_PUT_TIMEOUT = 60.0
STREAM_READ_TIMEOUT = 90.0  # ntfy sends a keepalive every ~45 s
DOWNLOAD_TIMEOUT = 20.0
POLL_TIMEOUT = 20.0
HEALTH_TIMEOUT = 10.0
# ntfy limits "sensitive" requests (publish, poll, subscribe) per IP to a bucket of 60 refilled one
# per 5 s, so polling (the fallback mode) is deliberately slower than the refill rate.
DEFAULT_POLL_INTERVAL = 10.0
# A cold start subscribes from the whole freshness window (MAX_SKEW_MS + a margin): everything older is
# dropped anyway, everything younger must be asked for, even when no ntfy id is stored for the relay.
SINCE_FALLBACK = "16m"
SINCE_ID_MAX_AGE = 16 * 60.0  # seconds; a stored ntfy id older than the window is useless (and may have left the cache)
RECONNECT_MIN, RECONNECT_MAX = 1.0, 30.0
RETRY_AFTER_MAX = 120.0  # seconds; the longest a relay's Retry-After header is honoured
DEFAULT_WAIT_TIMEOUT = 600.0
NTFY_CODE_MESSAGE_QUOTA = 42908  # ntfy error code: daily message quota reached (per visitor IP)

DEFAULT_DIR = os.path.join("~", ".config", "ccmail")
PAIRING_FILE = "pairing.json"
STATE_FILE = "state.json"
LOG_FILE = "log.jsonl"
LOCK_FILE = ".state.lock"

USER_AGENT = f"ccmail-cloud/{__version__}"
EXIT_OK, EXIT_ERROR, EXIT_INTERRUPTED = 0, 3, 130


class CcmailError(Exception):
    """A local problem (bad input, no pairing, no relay reachable). Maps to exit code 3."""


class DecryptError(Exception):
    """The body is not a valid message for this key/direction. Such messages are ignored."""


# --------------------------------------------------------------------------------------
# Crypto: AES-256-GCM, key = SHA-256("ccm1-key|" || secret), AAD = direction ("a" / "b")
# --------------------------------------------------------------------------------------


def b64url_encode(data: bytes) -> str:
    """base64url without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    """Strict base64url decoding; padding is optional, any other character is an error."""
    text = text.strip().rstrip("=")
    if not B64URL_RE.match(text) or len(text) % 4 == 1:
        raise ValueError("not base64url")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as exc:
        raise ValueError("not base64url") from exc


def derive_key(secret: bytes) -> bytes:
    """32-byte AES key from the 32-byte pairing secret."""
    if len(secret) != SECRET_LEN:
        raise ValueError(f"secret must be {SECRET_LEN} bytes")
    return hashlib.sha256(KEY_LABEL + secret).digest()


def encrypt(key: bytes, direction: str, plaintext: bytes, nonce: bytes | None = None) -> str:
    """Return the wire body base64url(nonce || ciphertext || tag). ``nonce`` is only for tests."""
    if direction not in DIRECTIONS:
        raise ValueError("direction must be 'a' or 'b'")
    if nonce is None:
        nonce = secrets.token_bytes(NONCE_LEN)
    if len(nonce) != NONCE_LEN:
        raise ValueError(f"nonce must be {NONCE_LEN} bytes")
    sealed = AESGCM(key).encrypt(nonce, plaintext, direction.encode("utf-8"))
    return b64url_encode(nonce + sealed)


def decrypt(key: bytes, direction: str, wire: str) -> bytes:
    """Inverse of :func:`encrypt`. Raises DecryptError on any malformed or forged input."""
    if direction not in DIRECTIONS:
        raise ValueError("direction must be 'a' or 'b'")
    try:
        raw = b64url_decode(wire)
    except ValueError as exc:
        raise DecryptError("bad encoding") from exc
    if len(raw) < NONCE_LEN + TAG_LEN:
        raise DecryptError("too short")
    try:
        return AESGCM(key).decrypt(raw[:NONCE_LEN], raw[NONCE_LEN:], direction.encode("utf-8"))
    except InvalidTag as exc:
        raise DecryptError("authentication failed") from exc


def dump_json(obj: Any) -> str:
    """The one JSON spelling used on the wire: compact, UTF-8 (no \\u escapes for non-ASCII)."""
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def encode_message(key: bytes, direction: str, obj: dict, nonce: bytes | None = None) -> str:
    """JSON object -> encrypted wire body."""
    return encrypt(key, direction, dump_json(obj).encode("utf-8"), nonce)


def decode_message(key: bytes, direction: str, wire: str) -> dict:
    """Encrypted wire body -> JSON object. Raises DecryptError if it is not one of ours."""
    plaintext = decrypt(key, direction, wire)
    try:
        obj = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise DecryptError("not JSON") from exc
    if not isinstance(obj, dict):
        raise DecryptError("not a JSON object")
    return obj


# --------------------------------------------------------------------------------------
# Messages: {"v":1,"id":"<uuid4>","ts":<unix_ms>,"from":"cloud"|"device","text":"..."}
# --------------------------------------------------------------------------------------


def now_ms() -> int:
    return int(time.time() * 1000)


def make_message(text: str, sender: str = ME, ts: int | None = None, msg_id: str | None = None) -> dict:
    return {
        "v": PROTOCOL_VERSION,
        "id": msg_id or str(uuid.uuid4()),
        "ts": now_ms() if ts is None else int(ts),
        "from": sender,
        "text": text,
    }


def _is_int(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def validate_message(obj: Any, sender: str | None = PEER) -> dict | None:
    """The message if it has the v1 shape, else None (a malformed message is ignored like a forged one).

    ``sender`` is what ``from`` must be: the peer for anything received (the direction AAD already
    proves which side encrypted it, so a different name could only be an attempt to pass for someone
    else, e.g. the human), ``None`` to check the shape only.
    """
    if not isinstance(obj, dict):
        return None
    v, mid, ts, who, text = obj.get("v"), obj.get("id"), obj.get("ts"), obj.get("from"), obj.get("text")
    if not (_is_int(v) and int(v) == PROTOCOL_VERSION):
        return None
    if not isinstance(mid, str) or not 1 <= len(mid) <= 64:
        return None
    if not _is_int(ts) or ts != ts:  # NaN
        return None
    if not isinstance(who, str) or not 1 <= len(who) <= 32 or not isinstance(text, str):
        return None
    if sender is not None and who != sender:
        return None
    if len(text.encode("utf-8")) > MAX_TEXT_BYTES:
        return None
    return {"v": PROTOCOL_VERSION, "id": mid, "ts": int(ts), "from": who, "text": text}


class Inbox:
    """Accepts each valid, fresh message from ``sender`` once: |now - ts| <= 15 min and an id not
    seen before. Remembers the last ``keep`` ids (persisted in state.json between runs)."""

    def __init__(self, seen_ids: Iterable[str] = (), keep: int = SEEN_IDS_KEEP, max_skew_ms: int = MAX_SKEW_MS,
                 clock_ms: Callable[[], int] = now_ms, sender: str | None = PEER):
        self.keep, self.max_skew_ms, self.clock_ms, self.sender = keep, max_skew_ms, clock_ms, sender
        self._seen: OrderedDict[str, None] = OrderedDict()
        for mid in seen_ids:
            if isinstance(mid, str):
                self._seen[mid] = None
        self._trim()

    def _trim(self) -> None:
        while len(self._seen) > self.keep:
            self._seen.popitem(last=False)

    def accept(self, obj: Any) -> dict | None:
        """The validated message if it is new and fresh (and records its id), else None."""
        msg = validate_message(obj, self.sender)
        if msg is None:
            return None
        if abs(self.clock_ms() - msg["ts"]) > self.max_skew_ms:
            return None
        if msg["id"] in self._seen:
            return None
        self._seen[msg["id"]] = None
        self._trim()
        return msg

    def seen_list(self) -> list[str]:
        return list(self._seen)


# --------------------------------------------------------------------------------------
# Pairing: "ccm1:<topic>:<secret_b64url>", topic = "ccm" + 20 lowercase base32 chars
# --------------------------------------------------------------------------------------


def normalize_relays(urls: Iterable[str]) -> tuple[str, ...]:
    """Validated, de-duplicated relay base URLs (``http(s)://host[:port][/path]``, no trailing slash)."""
    out: list[str] = []
    for raw in urls:
        url = str(raw).strip().rstrip("/")
        if not url:
            continue
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc or parsed.query or parsed.fragment \
                or any(ch.isspace() for ch in url):
            raise CcmailError(f"invalid relay URL {url!r} (expected https://host[:port])")
        if url not in out:
            out.append(url)
    if not out:
        raise CcmailError("the relay list is empty")
    return tuple(out)


class Pairing:
    def __init__(self, topic: str, secret: bytes, relays: Iterable[str] | None = None):
        if not TOPIC_RE.match(topic):
            raise ValueError("invalid topic")
        if len(secret) != SECRET_LEN:
            raise ValueError("invalid secret length")
        self.topic = topic
        self.secret = secret
        self.relays = normalize_relays(relays) if relays else DEFAULT_RELAYS

    def __repr__(self) -> str:  # never shows the secret
        return f"Pairing(topic={self.topic!r}, relays={self.relays!r}, secret=<hidden>)"

    @property
    def key(self) -> bytes:
        return derive_key(self.secret)

    def to_string(self) -> str:
        return f"{PAIRING_PREFIX}:{self.topic}:{b64url_encode(self.secret)}"


def new_pairing(relays: Iterable[str] | None = None) -> Pairing:
    topic = TOPIC_PREFIX + "".join(secrets.choice(TOPIC_ALPHABET) for _ in range(TOPIC_RANDOM_LEN))
    return Pairing(topic, secrets.token_bytes(SECRET_LEN), relays)


def parse_pairing(text: str, relays: Iterable[str] | None = None) -> Pairing:
    """Parse ``ccm1:<topic>:<secret>``. Error messages never echo the input (it holds the secret)."""
    parts = text.strip().split(":")
    if len(parts) != 3 or parts[0] != PAIRING_PREFIX:
        raise CcmailError('pairing string must look like "ccm1:<topic>:<secret>"')
    topic, secret_b64 = parts[1], parts[2]
    if not TOPIC_RE.match(topic):
        raise CcmailError("pairing string has an invalid topic (expected 'ccm' + 20 base32 characters)")
    try:
        secret = b64url_decode(secret_b64)
    except ValueError:
        raise CcmailError("pairing string has an invalid secret (not base64url)") from None
    if len(secret) != SECRET_LEN:
        raise CcmailError("pairing string has an invalid secret (expected 32 bytes)")
    return Pairing(topic, secret, relays)


def _write_private(path: str, text: str) -> None:
    """Write a file atomically with mode 0600 (directory 0700)."""
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=directory)  # mkstemp creates the file 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def save_pairing(pairing: Pairing, path: str) -> None:
    data = {
        "v": PROTOCOL_VERSION,
        "topic": pairing.topic,
        "secret": b64url_encode(pairing.secret),
        "relays": list(pairing.relays),
        "paired_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    _write_private(path, json.dumps(data, indent=2) + "\n")
    os.chmod(path, 0o600)


def load_pairing(path: str, relays_override: Iterable[str] | None = None) -> Pairing:
    if not os.path.exists(path):
        raise CcmailError('not paired yet. Run: ccmail.py pair --new   (then paste the printed string on the device)')
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        topic = data["topic"]
        secret = b64url_decode(data["secret"])
        file_relays = data.get("relays")
    except (OSError, ValueError, KeyError, TypeError):
        raise CcmailError(f"pairing file {path} is unreadable; pair again") from None
    if not isinstance(topic, str) or not TOPIC_RE.match(topic) or len(secret) != SECRET_LEN:
        raise CcmailError(f"pairing file {path} is invalid; pair again")
    if os.name == "posix" and os.stat(path).st_mode & 0o077:
        os.chmod(path, 0o600)  # someone loosened the permissions; tighten them again
    relays: Iterable[str] | None = relays_override
    if relays is None and isinstance(file_relays, list) and file_relays and all(isinstance(u, str) for u in file_relays):
        relays = file_relays
    return Pairing(topic, secret, relays)


# --------------------------------------------------------------------------------------
# Local state (state.json) and log (log.jsonl)
# --------------------------------------------------------------------------------------


class State:
    """``state.json``: the last ntfy message id per relay (with when it was seen), the last 500
    message ids accepted, the relay that worked last. ``save`` merges with what another ccmail
    process may have written meanwhile (a ``watch`` and a ``send`` can run side by side)."""

    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        self.data = self._empty()
        self._active_changed = False
        self.load()

    @staticmethod
    def _empty() -> dict:
        return {"v": PROTOCOL_VERSION, "seen_ids": [], "last_ids": {}, "active_relay": None}

    @classmethod
    def _clean(cls, data: Any) -> dict:
        out = cls._empty()
        if not isinstance(data, dict):
            return out
        seen = data.get("seen_ids")
        if isinstance(seen, list):
            out["seen_ids"] = [m for m in seen if isinstance(m, str)][-SEEN_IDS_KEEP:]
        last = data.get("last_ids")
        if isinstance(last, dict):
            for url, entry in last.items():
                if isinstance(url, str) and isinstance(entry, dict) and isinstance(entry.get("id"), str) \
                        and _is_int(entry.get("at")):
                    out["last_ids"][url] = {"id": entry["id"], "at": float(entry["at"])}
        active = data.get("active_relay")
        if isinstance(active, str):
            out["active_relay"] = active
        return out

    def _read_disk(self) -> dict:
        try:
            with open(self.path, encoding="utf-8") as fh:
                return self._clean(json.load(fh))
        except (OSError, ValueError):
            return self._empty()

    def load(self) -> None:
        with self._lock:
            self.data = self._read_disk()

    def last_id(self, relay_url: str) -> tuple[str, float] | None:
        with self._lock:
            entry = self.data["last_ids"].get(relay_url)
            return (entry["id"], entry["at"]) if entry else None

    def set_last_id(self, relay_url: str, ntfy_id: str) -> None:
        with self._lock:
            self.data["last_ids"][relay_url] = {"id": ntfy_id, "at": time.time()}

    @property
    def seen_ids(self) -> list[str]:
        with self._lock:
            return list(self.data["seen_ids"])

    def set_seen_ids(self, ids: Iterable[str]) -> None:
        with self._lock:
            self.data["seen_ids"] = list(ids)[-SEEN_IDS_KEEP:]

    @property
    def active_relay(self) -> str | None:
        with self._lock:
            return self.data["active_relay"]

    def set_active_relay(self, url: str) -> None:
        with self._lock:
            self.data["active_relay"] = url
            self._active_changed = True

    def _merge(self, disk: dict, mem: dict) -> dict:
        out = self._empty()
        seen = list(disk["seen_ids"])
        known = set(seen)
        for mid in mem["seen_ids"]:
            if mid not in known:
                seen.append(mid)
                known.add(mid)
        out["seen_ids"] = seen[-SEEN_IDS_KEEP:]
        out["last_ids"] = dict(disk["last_ids"])
        for url, entry in mem["last_ids"].items():
            current = out["last_ids"].get(url)
            if current is None or entry["at"] >= current["at"]:
                out["last_ids"][url] = dict(entry)
        if self._active_changed or disk["active_relay"] is None:
            out["active_relay"] = mem["active_relay"]
        else:
            out["active_relay"] = disk["active_relay"]
        return out

    def save(self) -> None:
        with self._lock:
            directory = os.path.dirname(self.path) or "."
            try:
                os.makedirs(directory, mode=0o700, exist_ok=True)
                with open(os.path.join(directory, LOCK_FILE), "a+") as lock:
                    fcntl.flock(lock, fcntl.LOCK_EX)
                    try:
                        merged = self._merge(self._read_disk(), self.data)
                        _write_private(self.path, json.dumps(merged, indent=1) + "\n")
                        self.data = merged
                        self._active_changed = False
                    finally:
                        fcntl.flock(lock, fcntl.LOCK_UN)
            except OSError as exc:
                sys.stderr.write(f"ccmail: warning: cannot save state to {self.path}: {exc}\n")


def append_log(path: str, entry: dict) -> None:
    """One JSON line per message, appended (O_APPEND: whole small writes do not interleave).

    Past LOG_MAX_BYTES the file is renamed to ``<path>.1`` (replacing the previous generation), so
    the log never grows without bound and ``history`` keeps reading only the last few lines. The
    rename happens under the state lock: two ccmail processes may append at the same time."""
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, mode=0o700, exist_ok=True)
    line = dump_json(entry) + "\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, line.encode("utf-8"))
        size = os.fstat(fd).st_size
    finally:
        os.close(fd)
    if size > LOG_MAX_BYTES:
        rotate_log(path)


def rotate_log(path: str) -> None:
    directory = os.path.dirname(path) or "."
    try:
        with open(os.path.join(directory, LOCK_FILE), "a+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                if os.path.getsize(path) > LOG_MAX_BYTES:  # another process may have rotated it meanwhile
                    os.replace(path, path + ".1")
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)
    except OSError:
        pass  # the log is a convenience; a failed rotation only means a bigger file


def _tail_lines(path: str, count: int) -> tuple[list[bytes], bool]:
    """The last ``count`` non-empty lines of a file, read backwards from its end in LOG_TAIL_CHUNK
    pieces (never the whole file). Returns (lines, reached_the_beginning)."""
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            position = fh.tell()
            pieces: list[bytes] = []
            newlines = 0
            while position > 0 and newlines <= count:
                step = min(LOG_TAIL_CHUNK, position)
                position -= step
                fh.seek(position)
                piece = fh.read(step)
                pieces.append(piece)
                newlines += piece.count(b"\n")
    except OSError:
        return [], True
    data = b"".join(reversed(pieces))
    lines = [ln for ln in data.split(b"\n") if ln.strip()]
    if position > 0 and lines:
        lines = lines[1:]  # the first piece boundary cut a line in half
    return lines[-count:], position == 0


def _parse_log_lines(lines: list[bytes]) -> list[dict]:
    out: list[dict] = []
    for raw in lines:
        try:
            obj = json.loads(raw.decode("utf-8"))
        except ValueError:
            continue  # a torn line (a write cut short)
        if isinstance(obj, dict):
            out.append(obj)
    return out


def read_log_tail(path: str, count: int = HISTORY_LINES) -> list[dict]:
    """The last ``count`` log entries, continuing into the rotated ``<path>.1`` when needed."""
    lines, complete = _tail_lines(path, count + 1)  # one spare line: the last one may be torn
    out = _parse_log_lines(lines)
    if len(out) < count and complete:
        missing = count - len(out)
        older, _ = _tail_lines(path + ".1", missing + 1)
        out = _parse_log_lines(older)[-missing:] + out
    return out[-count:]


# --------------------------------------------------------------------------------------
# Relays (ntfy) over plain urllib
# --------------------------------------------------------------------------------------


class RelayError(Exception):
    """HTTP or network failure talking to a relay."""

    def __init__(self, message: str, status: int | None = None, retry_after: float | None = None,
                 code: int | None = None):
        super().__init__(message)
        self.status = status
        self.retry_after = retry_after
        self.code = code  # ntfy's own error code from the JSON body (42908 = daily message quota)

    @property
    def retryable(self) -> bool:
        # 429 = rate limited (on ntfy.sh, per source IP), 413 = attachment/bandwidth limit, 5xx = server
        # trouble, None = network error: all of them are a reason to try the next relay.
        return self.status is None or self.status in (429, 413) or self.status >= 500


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """The relay never redirects; a redirect could only point a download somewhere else."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)


_OPENER = urllib.request.build_opener(_NoRedirects)  # otherwise like urlopen (proxies from the env)


def _http(method: str, url: str, data: bytes | None = None, headers: dict | None = None,
          timeout: float = 20.0, max_bytes: int | None = None) -> bytes:
    """One HTTP request; returns the body or raises RelayError."""
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("User-Agent", USER_AGENT)
    for name, value in (headers or {}).items():
        req.add_header(name, value)
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            if max_bytes is None:
                return resp.read()
            chunks, total = [], 0
            while True:
                chunk = resp.read1(64 * 1024)
                if not chunk:
                    return b"".join(chunks)
                total += len(chunk)
                if total > max_bytes:
                    raise RelayError(f"response from {url} is larger than {max_bytes} bytes", status=resp.status)
                chunks.append(chunk)
    except urllib.error.HTTPError as exc:
        detail, code = "", None
        try:
            body = json.loads(exc.read().decode("utf-8", "replace"))
            detail = str(body.get("error", ""))
            code = body.get("code") if isinstance(body.get("code"), int) else None
        except Exception:  # noqa: BLE001 - the error body is optional decoration
            pass
        retry_after = None
        if exc.headers and str(exc.headers.get("Retry-After", "")).isdigit():
            retry_after = float(exc.headers["Retry-After"])
        msg = f"HTTP {exc.code}" + (f": {detail}" if detail else "")
        raise RelayError(msg, status=exc.code, retry_after=retry_after, code=code) from None
    except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise RelayError(f"network error: {reason}") from None


def _parse_json_line(line: bytes | str) -> dict | None:
    if isinstance(line, bytes):
        line = line.decode("utf-8", "replace")
    line = line.strip()
    if not line:
        return None
    try:
        obj = json.loads(line)
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


class Relay:
    """One ntfy relay for one paired topic. ``direction`` is "a" (cloud -> device) or "b"."""

    def __init__(self, base_url: str, topic: str, http: Callable[..., bytes] | None = None):
        self.base_url = base_url.rstrip("/")
        self.topic = topic
        self._http = http or _http
        self._file_prefix = f"{self.base_url}/file/"

    def __repr__(self) -> str:
        return f"Relay({self.base_url!r})"

    def topic_url(self, direction: str) -> str:
        return f"{self.base_url}/{self.topic}-{direction}"

    def publish(self, direction: str, body: str, time_left: float | None = None) -> dict:
        """Publish one wire body; long bodies are PUT as an attachment named ``<direction>.bin``.
        Raises RelayError (the pool then tries the next relay)."""
        data = body.encode("ascii")
        if len(data) > ATTACHMENT_THRESHOLD:
            method, headers, timeout = "PUT", {"Filename": f"{direction}.bin"}, ATTACHMENT_PUT_TIMEOUT
        else:
            method, headers, timeout = "POST", {"Content-Type": "text/plain"}, PUBLISH_READ_TIMEOUT
        headers["X-Firebase"] = "no"  # no need to forward ciphertext to Google FCM
        if time_left is not None:
            timeout = max(1.0, min(timeout, time_left))
        reply = self._http(method, self.topic_url(direction), data=data, headers=headers, timeout=timeout)
        try:
            obj = json.loads(reply.decode("utf-8") or "{}")
        except ValueError:
            return {}
        return obj if isinstance(obj, dict) else {}

    def poll(self, direction: str, since: str) -> list[dict]:
        """Cached messages of a topic since a message id / duration ("10m") / unix timestamp."""
        qs = urllib.parse.urlencode({"poll": "1", "since": str(since)})
        raw = self._http("GET", f"{self.topic_url(direction)}/json?{qs}", timeout=POLL_TIMEOUT,
                         max_bytes=MAX_ATTACHMENT_BYTES)
        out = []
        for line in raw.decode("utf-8", "replace").splitlines():
            obj = _parse_json_line(line)
            if obj is not None:
                out.append(obj)
        return out

    def stream(self, direction: str, since: str) -> Iterator[dict]:
        """Long-lived JSON stream: one event per line (open, keepalive, message)."""
        qs = urllib.parse.urlencode({"since": str(since)})
        req = urllib.request.Request(f"{self.topic_url(direction)}/json?{qs}", method="GET")
        req.add_header("User-Agent", USER_AGENT)
        try:
            resp = _OPENER.open(req, timeout=STREAM_READ_TIMEOUT)
        except urllib.error.HTTPError as exc:
            raise RelayError(f"HTTP {exc.code}", status=exc.code) from None
        except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
            raise RelayError(f"network error: {getattr(exc, 'reason', exc)}") from None
        with resp:
            while True:
                try:
                    line = resp.readline(1024 * 1024)
                except (http.client.HTTPException, OSError) as exc:
                    raise RelayError(f"stream broken: {exc}") from None
                if not line:
                    raise RelayError("stream closed by relay")
                obj = _parse_json_line(line)
                if obj is not None:
                    yield obj

    def health(self) -> float:
        """Milliseconds for GET /v1/health; raises RelayError when the relay is not usable."""
        start = time.monotonic()
        raw = self._http("GET", f"{self.base_url}/v1/health", timeout=HEALTH_TIMEOUT, max_bytes=65536)
        elapsed = (time.monotonic() - start) * 1000.0
        obj = _parse_json_line(raw)
        if obj is not None and obj.get("healthy") is False:
            raise RelayError("relay reports unhealthy")
        return elapsed

    def is_relay_file_url(self, url: str) -> bool:
        """``<relay>/file/<id>[.ext]``: how ntfy serves files uploaded to it (and nothing else)."""
        return url.startswith(self._file_prefix) and bool(ATTACHMENT_FILE_RE.match(url[len(self._file_prefix):]))

    def fetch_body(self, event: dict) -> str | None:
        """The wire body of an ntfy message event: the attachment if any, else ``message``.

        Anyone who learned the topic can post to it, also with ``Attach: <any url>``, so only files
        uploaded to this relay itself are downloaded, only when their announced size is plausible,
        never following redirects.
        """
        attachment = event.get("attachment")
        if isinstance(attachment, dict) and attachment.get("url"):
            url = str(attachment["url"])
            if not self.is_relay_file_url(url):
                return None
            size = attachment.get("size")
            if not _is_int(size) or not 0 < size <= MAX_ATTACHMENT_BYTES:
                return None
            raw = self._http("GET", url, timeout=DOWNLOAD_TIMEOUT, max_bytes=MAX_ATTACHMENT_BYTES)
            return raw.decode("ascii", "replace").strip()
        message = event.get("message")
        return message if isinstance(message, str) else None


class RelayPool:
    """The ordered relay list. A publish goes to the first relay that accepts it (HTTP 429, 413, 5xx
    and network errors move on to the next one, cycling with backoff within PUBLISH_BUDGET); the
    relay that worked is tried first from then on (and persisted through ``on_active``)."""

    def __init__(self, base_urls: Iterable[str], topic: str, *, active: str | None = None,
                 notice: Callable[[str], None] | None = None, on_active: Callable[[str], None] | None = None,
                 clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
                 http: Callable[..., bytes] | None = None):
        self.relays = [Relay(url, topic, http=http) for url in normalize_relays(base_urls)]
        by_url = {r.base_url: r for r in self.relays}
        self.active = by_url.get(active or "", self.relays[0])
        self.notice, self.on_active = notice, on_active
        self.clock, self.sleep = clock, sleep

    @property
    def base_urls(self) -> tuple[str, ...]:
        return tuple(r.base_url for r in self.relays)

    def _say(self, message: str) -> None:
        if self.notice:
            self.notice(message)

    def order(self) -> list[Relay]:
        """Publish order: the relay that worked last, then the list order."""
        return [self.active] + [r for r in self.relays if r is not self.active]

    def publish(self, direction: str, body: str) -> tuple[dict, Relay]:
        """Publish to the first relay that accepts the body; raises CcmailError when none does."""
        deadline = self.clock() + PUBLISH_BUDGET
        delay = 1.0
        errors: dict[str, str] = {}
        first_pass = True
        while True:
            any_retryable = False
            for relay in self.order():
                time_left = deadline - self.clock()
                if time_left <= 0 and not first_pass:
                    break
                try:
                    reply = relay.publish(direction, body, time_left=max(time_left, 1.0))
                except RelayError as exc:
                    errors[relay.base_url] = str(exc)
                    any_retryable = any_retryable or exc.retryable
                    self._say(f"relay {relay.base_url}: {exc}")
                    continue
                if relay is not self.active:
                    self._say(f"using relay {relay.base_url}")
                    self.active = relay
                    if self.on_active:
                        self.on_active(relay.base_url)
                return reply, relay
            first_pass = False
            remaining = deadline - self.clock()
            if remaining <= 0 or not any_retryable:
                break
            self.sleep(min(delay, remaining))
            delay = min(delay * 2, 8.0)
        summary = "; ".join(f"{url}: {err}" for url, err in errors.items())
        raise CcmailError(f"no relay accepted the message ({summary})")


# --------------------------------------------------------------------------------------
# Receiving: every relay at once (one thread each), events funnelled into one queue
# --------------------------------------------------------------------------------------


class Receiver:
    """Subscribes to ``<topic>-<direction>`` on every relay concurrently. Each relay thread streams
    ``/json?since=...`` (reconnecting with backoff 1 s -> 30 s) or, with ``poll_interval``, polls
    ``/json?poll=1&since=...``, fetches each message's body (inline or attachment) and puts
    ``(relay, event, body)`` in ``queue``; the caller decrypts and de-duplicates (the same message
    may arrive through two relays).

    The resume cursor of a relay (``_last_seen``, the ntfy id the next subscription starts after)
    only moves past an event once its body is in hand or the event was definitively given up on:
    an attachment download that fails is retried DOWNLOAD_ATTEMPTS times, then the thread
    reconnects from the previous id so the relay re-sends the event, and only when that second
    round fails too is the message dropped (with a notice). A transient 503 or a slow proxy never
    silently loses a message, which would otherwise be the normal path for anything over ~2.5 KB."""

    def __init__(self, relays: Iterable[Relay], direction: str, state: State, *,
                 poll_interval: float | None = None, notice: Callable[[str], None] | None = None,
                 sleep: Callable[[float], bool] | None = None):
        self.relays = list(relays)
        self.direction = direction
        self.state = state
        self.poll_interval = poll_interval
        self.notice = notice
        self.queue: queue.Queue = queue.Queue()
        self.stop = threading.Event()
        self.threads: list[threading.Thread] = []
        self._last_seen: dict[str, str] = {}  # relay url -> last ntfy message id whose body was handled
        self._download_rounds: dict[tuple[str, str], int] = {}  # (relay url, ntfy id) -> rounds of failed downloads
        self._sleep = sleep or self.stop.wait  # returns True when interrupted by close()

    def _say(self, message: str) -> None:
        if self.notice:
            self.notice(message)

    def start(self) -> None:
        for relay in self.relays:
            thread = threading.Thread(target=self._run, args=(relay,), name=f"ccmail-{relay.base_url}", daemon=True)
            thread.start()
            self.threads.append(thread)

    def close(self) -> None:
        self.stop.set()

    def since_for(self, relay: Relay) -> str:
        """``since=`` for the next subscription: the last message id handled on that relay when it is
        younger than the freshness window, else the whole window (de-duplication covers the overlap)."""
        last = self._last_seen.get(relay.base_url)
        if last:
            return last
        stored = self.state.last_id(relay.base_url)
        if stored and NTFY_ID_RE.match(stored[0]) and 0 <= time.time() - stored[1] < SINCE_ID_MAX_AGE:
            return stored[0]
        return SINCE_FALLBACK

    def _fetch(self, relay: Relay, event: dict) -> str | None:
        """The body of a message event, with retries; None when the event is not for us or was given
        up on; raises RelayError (-> reconnect from the previous id) after the first failed round."""
        ntfy_id = event.get("id")
        last_error: RelayError | None = None
        for attempt in range(1, DOWNLOAD_ATTEMPTS + 1):
            try:
                return relay.fetch_body(event)
            except RelayError as exc:
                last_error = exc
                if not exc.retryable:
                    break  # 404 = the file expired on the relay; nothing to retry
                if attempt < DOWNLOAD_ATTEMPTS:
                    if self._sleep(DOWNLOAD_BACKOFF[min(attempt, len(DOWNLOAD_BACKOFF)) - 1]):
                        raise RelayError("interrupted")
        key = (relay.base_url, str(ntfy_id))
        rounds = self._download_rounds.get(key, 0) + 1
        self._download_rounds[key] = rounds
        if rounds < 2 and last_error is not None and last_error.retryable:
            raise RelayError(f"attachment of message {ntfy_id} not downloadable ({last_error}); reconnecting to retry it")
        self._say(f"relay {relay.base_url}: giving up on message {ntfy_id}: {last_error}")
        self._download_rounds.pop(key, None)
        return None

    def _offer(self, relay: Relay, event: dict) -> None:
        """Fetch the body of a message event and queue it; the cursor moves only after that."""
        if event.get("event") != "message":
            return
        body = self._fetch(relay, event)
        ntfy_id = event.get("id")
        if isinstance(ntfy_id, str) and NTFY_ID_RE.match(ntfy_id):
            self._last_seen[relay.base_url] = ntfy_id
        self.queue.put((relay, event, body))

    def _run(self, relay: Relay) -> None:
        delay = RECONNECT_MIN
        while not self.stop.is_set():
            since = self.since_for(relay)
            wait = delay
            try:
                if self.poll_interval:
                    for event in relay.poll(self.direction, since):
                        self._offer(relay, event)
                    delay = RECONNECT_MIN
                    self.stop.wait(self.poll_interval)
                    continue
                for event in relay.stream(self.direction, since):
                    if self.stop.is_set():
                        return
                    if event.get("event") == "message":
                        self._offer(relay, event)
                    else:
                        delay = RECONNECT_MIN  # an open/keepalive event: the connection is healthy
            except RelayError as exc:
                if self.stop.is_set():
                    return
                if exc.retry_after:
                    wait = max(delay, min(exc.retry_after, RETRY_AFTER_MAX))
                self._say(f"relay {relay.base_url}: {exc}; retrying in {wait:.0f} s")
            except Exception as exc:  # noqa: BLE001 - a relay thread must never die silently
                if self.stop.is_set():
                    return
                self._say(f"relay {relay.base_url}: {exc.__class__.__name__}: {exc}; retrying in {wait:.0f} s")
            self.stop.wait(wait)
            delay = min(delay * 2, RECONNECT_MAX)

    def next_event(self, timeout: float) -> tuple[Relay, dict, str | None] | None:
        try:
            return self.queue.get(timeout=timeout)
        except queue.Empty:
            return None


# --------------------------------------------------------------------------------------
# CLI context
# --------------------------------------------------------------------------------------


def relays_from_env(env: dict | None = None) -> tuple[str, ...] | None:
    env = os.environ if env is None else env
    text = (env.get("CCMAIL_RELAYS") or "").strip()
    return normalize_relays(text.split(",")) if text else None


class Context:
    def __init__(self, directory: str, relays: Iterable[str] | None = None, verbose: bool = False):
        self.dir = directory
        self.pairing_path = os.path.join(directory, PAIRING_FILE)
        self.state_path = os.path.join(directory, STATE_FILE)
        self.log_path = os.path.join(directory, LOG_FILE)
        self.relays_override = tuple(relays) if relays else None
        self.verbose = verbose
        self._pairing: Pairing | None = None
        self._state: State | None = None
        self._pool: RelayPool | None = None

    def say(self, message: str) -> None:
        sys.stderr.write(f"ccmail: {message}\n")
        sys.stderr.flush()

    def note(self, message: str) -> None:
        if self.verbose:
            self.say(message)

    @property
    def pairing(self) -> Pairing:
        if self._pairing is None:
            self._pairing = load_pairing(self.pairing_path, self.relays_override)
        return self._pairing

    @property
    def key(self) -> bytes:
        return self.pairing.key

    @property
    def state(self) -> State:
        if self._state is None:
            self._state = State(self.state_path)
        return self._state

    @property
    def pool(self) -> RelayPool:
        if self._pool is None:
            self._pool = RelayPool(self.pairing.relays, self.pairing.topic, active=self.state.active_relay,
                                   notice=self.say, on_active=self.state.set_active_relay)
        return self._pool


# --------------------------------------------------------------------------------------
# Output formatting
# --------------------------------------------------------------------------------------


def sanitize(text: str, one_line: bool) -> str:
    """Messages are untrusted data: control characters (terminal escapes...) are shown escaped.
    With ``one_line`` newlines become the two characters ``\\n`` so one message stays one line."""
    out = []
    for ch in text:
        code = ord(ch)
        if ch == "\n":
            out.append("\\n" if one_line else "\n")
        elif ch == "\t":
            out.append("\t")
        elif ch == "\\" and one_line:
            out.append("\\\\")
        elif code < 32 or code == 127 or 0x80 <= code < 0xA0 or ch in "  ":
            out.append(f"\\x{code:02x}" if code < 256 else f"\\u{code:04x}")
        else:
            out.append(ch)
    return "".join(out)


def format_message(msg: dict, one_line: bool, with_date: bool = False, sender: str = PEER) -> str:
    """``[sender @ HH:MM:SS] text`` (local time of the message's own timestamp). The label is the
    side the message came from, never the payload's ``from`` field: what a reader sees in the
    brackets is decided here, not by whoever wrote the message."""
    stamp = time.strftime("%Y-%m-%d %H:%M:%S" if with_date else "%H:%M:%S", time.localtime(msg["ts"] / 1000.0))
    text = sanitize(str(msg.get("text", "")), one_line)
    if not one_line:
        text = text.replace("\n", "\n    ")  # continuation lines indented: a header can only be at column 0
    return f"[{sender} @ {stamp}] {text}"


def emit(line: str) -> None:
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def log_entry(direction: str, msg: dict, relay: str | None, ntfy_id: Any = None) -> dict:
    return {
        "dir": direction,  # "sent" or "recv"
        "id": msg["id"],
        "ts": msg["ts"],
        "from": msg["from"],
        "text": msg["text"],
        "relay": relay,
        "ntfy_id": ntfy_id if isinstance(ntfy_id, str) else None,
        "at": round(time.time(), 3),
    }


# --------------------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------------------


def cmd_pair(args: argparse.Namespace, ctx: Context) -> int:
    if args.show:
        pairing = ctx.pairing
        emit(pairing.to_string())
        ctx.say(f"(this is the pairing string from {ctx.pairing_path}; it contains the secret)")
        return EXIT_OK
    if args.new:
        if os.path.exists(ctx.pairing_path) and not args.force:
            raise CcmailError(f"{ctx.pairing_path} exists; add --force to replace it (the device must then pair again)")
        pairing = new_pairing(ctx.relays_override)
        save_pairing(pairing, ctx.pairing_path)
        emit(pairing.to_string())
        ctx.say(f"saved to {ctx.pairing_path} (mode 600). On the device run: node ~/ccmail/ccmail.js pair \"<that string>\"")
        return EXIT_OK
    if not args.pairing:
        raise CcmailError('usage: ccmail.py pair --new   |   ccmail.py pair "ccm1:<topic>:<secret>"')
    pairing = parse_pairing(args.pairing, ctx.relays_override)
    save_pairing(pairing, ctx.pairing_path)
    ctx.say(f"paired with topic {pairing.topic}; saved to {ctx.pairing_path} (mode 600)")
    return EXIT_OK


def read_text_argument(args: argparse.Namespace) -> str:
    if args.text:
        text = " ".join(args.text)
    else:
        text = sys.stdin.read()
        if text.endswith("\n"):
            text = text[:-1]
    if not text.strip():
        raise CcmailError("nothing to send (empty text)")
    if len(text.encode("utf-8")) > MAX_TEXT_BYTES:
        raise CcmailError(f"message too long (max {MAX_TEXT_BYTES} UTF-8 bytes)")
    return text


def cmd_send(args: argparse.Namespace, ctx: Context) -> int:
    text = read_text_argument(args)
    msg = make_message(text)
    wire = encode_message(ctx.key, SEND_DIR, msg)
    reply, relay = ctx.pool.publish(SEND_DIR, wire)
    ctx.state.save()
    append_log(ctx.log_path, log_entry("sent", msg, relay.base_url, reply.get("id")))
    ctx.note(f"sent via {relay.base_url} ({len(wire)} bytes on the wire)")
    emit(msg["id"])
    return EXIT_OK


def receive(ctx: Context, on_message: Callable[[dict, Relay, dict], bool], *, deadline: float | None,
            poll_interval: float | None) -> bool:
    """Run the receivers until ``on_message`` returns True (-> True) or ``deadline`` passes (-> False)."""
    inbox = Inbox(ctx.state.seen_ids)
    receiver = Receiver(ctx.pool.relays, RECV_DIR, ctx.state, poll_interval=poll_interval, notice=ctx.say)
    receiver.start()
    ignored = 0
    dirty, last_save = False, time.monotonic()
    try:
        while True:
            if deadline is not None and time.monotonic() >= deadline:
                return False
            item = receiver.next_event(timeout=1.0)  # short ticks: Ctrl-C and the deadline stay responsive
            if item is None:
                continue
            relay, event, body = item  # the body (inline or downloaded) is already in hand, or None
            ntfy_id = event.get("id")
            if isinstance(ntfy_id, str) and NTFY_ID_RE.match(ntfy_id):
                ctx.state.set_last_id(relay.base_url, ntfy_id)
                dirty = True
            try:
                msg = inbox.accept(decode_message(ctx.key, RECV_DIR, body)) if body else None
            except DecryptError:
                msg = None
            if msg is None:
                ignored += 1
                ctx.note(f"ignored a message on {relay.base_url} (not ours, stale or already seen)")
                # Anyone can post junk to a public topic: the cursor is persisted at most every few
                # seconds, not once per event (and at exit), so junk does not turn into disk writes.
                if dirty and time.monotonic() - last_save >= STATE_SAVE_INTERVAL:
                    ctx.state.save()
                    dirty, last_save = False, time.monotonic()
                continue
            ctx.state.set_seen_ids(inbox.seen_list())
            ctx.state.save()  # before printing: a reader that kills us after the line never sees it twice
            dirty, last_save = False, time.monotonic()
            append_log(ctx.log_path, log_entry("recv", msg, relay.base_url, ntfy_id))
            if on_message(msg, relay, event):
                return True
    finally:
        receiver.close()
        if dirty:
            ctx.state.save()


def cmd_wait(args: argparse.Namespace, ctx: Context) -> int:
    ctx.pool  # resolves the pairing before we block (a clear error instead of a silent wait)
    deadline = None if args.timeout <= 0 else time.monotonic() + args.timeout

    def show(msg: dict, relay: Relay, event: dict) -> bool:
        emit(dump_json(output_record(msg, relay, event)) if args.json else format_message(msg, one_line=False))
        return True

    if receive(ctx, show, deadline=deadline, poll_interval=args.poll):
        return EXIT_OK
    ctx.say(f"no message within {args.timeout:g} s")
    return EXIT_ERROR


def cmd_watch(args: argparse.Namespace, ctx: Context) -> int:
    ctx.pool
    ctx.note(f"watching {ctx.pairing.topic}-{RECV_DIR} on {', '.join(ctx.pool.base_urls)}")

    def show(msg: dict, relay: Relay, event: dict) -> bool:
        emit(dump_json(output_record(msg, relay, event)) if args.json else format_message(msg, one_line=True))
        return False

    receive(ctx, show, deadline=None, poll_interval=args.poll)
    return EXIT_OK  # pragma: no cover - only reached when interrupted


def output_record(msg: dict, relay: Relay, event: dict) -> dict:
    return {"id": msg["id"], "ts": msg["ts"], "from": msg["from"], "text": msg["text"],
            "relay": relay.base_url, "ntfy_id": event.get("id")}


def cmd_history(args: argparse.Namespace, ctx: Context) -> int:
    entries = read_log_tail(ctx.log_path, args.count)
    if not entries:
        ctx.say(f"no messages logged yet ({ctx.log_path})")
        return EXIT_OK
    for entry in entries:
        sender = {"sent": ME, "recv": PEER}.get(entry.get("dir"))  # the label comes from the direction logged
        msg = validate_message({"v": PROTOCOL_VERSION, "id": entry.get("id"), "ts": entry.get("ts"),
                                "from": entry.get("from"), "text": entry.get("text")}, sender) if sender else None
        if msg is None:
            continue
        if args.json:
            emit(dump_json(entry))
        else:
            emit(format_message(msg, one_line=False, with_date=True, sender=sender))
    return EXIT_OK


def cmd_status(args: argparse.Namespace, ctx: Context) -> int:
    emit(f"ccmail {__version__}  dir: {ctx.dir}")
    paired = os.path.exists(ctx.pairing_path)
    relays: tuple[str, ...]
    active = None
    if paired:
        try:
            pairing = ctx.pairing
            emit(f"pairing: topic {pairing.topic}  (send on {pairing.topic}-{SEND_DIR}, receive on {pairing.topic}-{RECV_DIR})")
            relays = pairing.relays
            active = ctx.state.active_relay
        except CcmailError as exc:
            emit(f"pairing: {exc}")
            relays = ctx.relays_override or relays_from_env() or DEFAULT_RELAYS
    else:
        emit("pairing: not paired (run: ccmail.py pair --new)")
        relays = ctx.relays_override or relays_from_env() or DEFAULT_RELAYS
    ok = 0
    for url in relays:
        try:
            ms = Relay(url, "ccmstatus").health()
            emit(f"relay {url}: ok ({ms:.0f} ms){'  [last used]' if url == active else ''}")
            ok += 1
        except RelayError as exc:
            emit(f"relay {url}: {exc}")
    if paired:
        entries = read_log_tail(ctx.log_path, HISTORY_LINES)  # the tail only: the log is rotated, never read whole
        received = [e for e in entries if e.get("dir") == "recv"]
        sent = [e for e in entries if e.get("dir") == "sent"]
        last = received[-1] if received else None
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(last["ts"] / 1000.0)) if last and _is_int(last.get("ts")) else "never"
        emit(f"log: last {len(entries)} entries: {len(sent)} sent, {len(received)} received; last received: {when}")
    return EXIT_OK if ok else EXIT_ERROR


# --------------------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ccmail.py", description="encrypted message line to the device's Claude Code (cccodroid)")
    parser.add_argument("--dir", help="config directory (default $CCMAIL_DIR or ~/.config/ccmail)")
    parser.add_argument("--relays", help="comma-separated relay base URLs (default $CCMAIL_RELAYS, pairing.json, then ntfy.sh + ntfy.envs.net)")
    parser.add_argument("-v", "--verbose", action="store_true", help="notes on stderr (relay used, ignored messages)")
    parser.add_argument("--version", action="version", version=f"ccmail {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("pair", help="create or save the pairing")
    p.add_argument("pairing", nargs="?", help='"ccm1:<topic>:<secret>"')
    p.add_argument("--new", action="store_true", help="generate a new pairing, save it and print it")
    p.add_argument("--force", action="store_true", help="with --new: replace an existing pairing")
    p.add_argument("--show", action="store_true", help="print the saved pairing string (contains the secret)")
    p.set_defaults(func=cmd_pair)

    p = sub.add_parser("send", help="send a message (text from the arguments or stdin); prints its id")
    p.add_argument("text", nargs="*")
    p.set_defaults(func=cmd_send)

    for name, func, help_text in (("wait", cmd_wait, "block until the next new message from the device"),
                                  ("watch", cmd_watch, "print every new message as it arrives, forever")):
        p = sub.add_parser(name, help=help_text)
        if name == "wait":
            p.add_argument("--timeout", type=float, default=DEFAULT_WAIT_TIMEOUT,
                           help=f"seconds to wait (default {DEFAULT_WAIT_TIMEOUT:g}; 0 = forever); exit 3 on timeout")
        p.add_argument("--poll", nargs="?", type=float, const=DEFAULT_POLL_INTERVAL, default=None, metavar="SECONDS",
                       help=f"poll instead of streaming, every SECONDS (default {DEFAULT_POLL_INTERVAL:g})")
        p.add_argument("--json", action="store_true", help="one JSON object per message instead of text")
        p.set_defaults(func=func)

    p = sub.add_parser("history", help=f"the last {HISTORY_LINES} messages (both directions) from the local log")
    p.add_argument("--count", "-n", type=int, default=HISTORY_LINES)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_history)

    p = sub.add_parser("status", help="relay reachability + pairing topic (never the secret)")
    p.set_defaults(func=cmd_status)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    directory = os.path.expanduser(args.dir or os.environ.get("CCMAIL_DIR") or DEFAULT_DIR)
    try:
        relays = normalize_relays(args.relays.split(",")) if args.relays else relays_from_env()
        ctx = Context(directory, relays, verbose=args.verbose)
        return args.func(args, ctx)
    except CcmailError as exc:
        sys.stderr.write(f"ccmail: {exc}\n")
        return EXIT_ERROR


def _sigterm(*_: Any) -> None:
    if len(sys.argv) > 1 and "wait" in sys.argv[1:]:
        sys.stderr.write("ccmail: SIGTERM while waiting (a tool's time limit? use: wait --timeout 100)\n")
    sys.exit(EXIT_INTERRUPTED)


def _entry() -> None:
    signal.signal(signal.SIGTERM, _sigterm)
    try:
        code = main()
    except KeyboardInterrupt:
        code = EXIT_INTERRUPTED
    except BrokenPipeError:
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except OSError:
            pass
        code = EXIT_OK
    sys.exit(code)


if __name__ == "__main__":
    _entry()
