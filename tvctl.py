#!/usr/bin/env python3
"""tvctl.py - cloud-side client for the "TV Bridge" Android TV app (protocol v1).

It encrypts a command, publishes it to the relay topic ``<topic>-c`` (the first ntfy relay of the
list that accepts it: ntfy.sh, then ntfy.envs.net), then polls ``<topic>-r`` until the TV answers
with the matching command id.

Usage (see README.md next to this file):

    tvctl.py pair "ctv1:<topic>:<secret>"      # saves ~/.config/ctv/pairing.json (chmod 600)
    tvctl.py ping | info | apps [--system]
    tvctl.py screenshot -o screen.png
    tvctl.py key HOME [--times 3]
    tvctl.py text "hello"
    tvctl.py launch <package> | url <https://...>
    tvctl.py disable <package> | enable <package>
    tvctl.py install <https://url.apk> [--sha256 ...]
    tvctl.py setting <namespace> <key> <value>
    tvctl.py shell-ro "<cmd>" | shell "<cmd>"
    tvctl.py pull <remote_path> -o <local>            # copy a file off the TV (asks on the TV unless Trusted mode is on)
    tvctl.py push <https-url> <remote_path> [--sha256 HEX]
    tvctl.py --device 192.168.0.67[:5555] shell-ro|shell|install|pull|push ...   # another LAN device (v1.1)

Exit codes: 0 ok, 2 denied, 3 error / expired / timeout / bad usage.

Only dependency outside the standard library: ``cryptography`` (pip install cryptography).
The pairing secret is never printed.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import http.client
import ipaddress
import json
import os
import re
import secrets
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Iterator

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:  # pragma: no cover - exercised only on machines without the package
    sys.stderr.write("tvctl.py needs the 'cryptography' package: pip install cryptography\n")
    sys.exit(3)

__version__ = "1.1.0"

# --------------------------------------------------------------------------------------
# Protocol constants (SPEC.md)
# --------------------------------------------------------------------------------------

PROTOCOL_VERSION = 1
PAIRING_PREFIX = "ctv1"
# Ordered relay list, the same on the TV (SPEC v1.1). ntfy.sh allows anonymous users 250 messages a
# day per source IP, and a cloud session shares its IP with many other users, so it often answers
# HTTP 429; ntfy.envs.net (17,280 messages/day, 15 MiB attachments) is the fallback. Override with
# $CTV_RELAYS (comma-separated), "relays" in pairing.json, or $CTV_RELAY / "relay" for one relay.
DEFAULT_RELAYS = ("https://ntfy.sh", "https://ntfy.envs.net")
DEFAULT_RELAY = DEFAULT_RELAYS[0]
DEFAULT_PAIRING_FILE = os.path.join("~", ".config", "ctv", "pairing.json")

DIR_COMMAND = "c"  # cloud -> TV; also the topic suffix "<topic>-c"
DIR_RESULT = "r"  # TV -> cloud; also the topic suffix "<topic>-r"

KEY_LABEL = b"ctv1-key|"
NONCE_LEN = 12
TAG_LEN = 16
SECRET_LEN = 32

ATTACHMENT_THRESHOLD = 3500  # encrypted bodies longer than this travel as an ntfy attachment
# The TV never publishes more than the largest attachment a relay of its list accepts (ntfy.sh:
# 2 MiB for anonymous users, ntfy.envs.net: 15 MiB; a `pull` result above ntfy.sh's cap travels
# through ntfy.envs.net), so a bigger (or size-less) attachment is not one of ours and is not
# downloaded.
MAX_ATTACHMENT_BYTES = 16 * 1024 * 1024
ATTACHMENT_DEADLINE = 20.0  # seconds for one whole attachment download (wall clock)
DOWNLOAD_READ_TIMEOUT = 5.0  # seconds without any data before a download is given up
ATTACHMENT_FILE_RE = re.compile(r"^[A-Za-z0-9]{1,64}(\.[A-Za-z0-9]{1,10})?$")  # <relay>/file/<id>[.ext]

TOPIC_RE = re.compile(r"^ctv[a-z2-7]{20}$")
B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*$")
PACKAGE_RE = re.compile(r"^[a-zA-Z0-9_.]+$")
SETTING_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

# Remote devices (SPEC v1.1-B): a command may carry {"device": {"host": <ipv4>, "port": N}} and then
# runs on that device's network adbd through the TV. Only private LAN IPv4 literals in plain
# dotted-decimal form (one spelling, so what the dialog shows is what is used), unprivileged ports.
DOTTED_DECIMAL_RE = re.compile(r"^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$")
DEFAULT_ADB_PORT = 5555
REMOTE_PORT_MIN, REMOTE_PORT_MAX = 1024, 65535
REMOTE_ACTIONS = frozenset({"shell", "shell_ro", "install_apk", "pull", "push"})
MAX_PULL_BYTES = 20 * 1024 * 1024
REMOTE_PATH_MAX_LEN = 1024
# Where `push` never writes (the TV refuses these without a dialog, like `dd of=` in a shell command):
# block devices and kernel interfaces, system partitions, boot / recovery images, init scripts, Magisk.
PUSH_DENIED_DIRS = ("/dev", "/proc", "/sys", "/system", "/vendor", "/product", "/odm", "/system_ext", "/apex", "/data/adb")
PUSH_DENIED_PREFIXES = ("/boot", "/recovery", "/init")

EXIT_OK = 0
EXIT_DENIED = 2
EXIT_ERROR = 3

DEFAULT_TIMEOUT = 90.0
LONG_TIMEOUT = 180.0  # screenshot / install
POLL_INTERVAL = 1.0
# ntfy limits every "sensitive" request (publish, poll, subscribe) per visitor IP to a bucket of 60,
# refilled one per 5 s (docs.ntfy.sh/config, "Request limits"); polls are not counted as messages,
# but they are not free either. So only the relay the command went to is polled every round and
# the other relays every SECONDARY_POLL_EVERY-th round (the TV answers on the relay the command
# arrived on unless that one refuses the result).
SECONDARY_POLL_EVERY = 3
PUBLISH_BUDGET = 30.0  # seconds spent cycling through the relays before giving up on a publish
POOL_ATTEMPTS_PER_RELAY = 1  # tries per relay per cycle: the next relay of the list is the retry
# A relay that accepts the connection but never answers (an overloaded origin behind a CDN can hold
# it for ~100 s) must not stall the failover: a command POST gets 15 s, an attachment PUT 60 s (the
# relay stores the file before it answers), both capped to what is left of PUBLISH_BUDGET.
PUBLISH_READ_TIMEOUT = 15.0
ATTACHMENT_PUT_TIMEOUT = 60.0
QUOTA_COOLDOWN = 600.0  # seconds a relay that reported "daily message quota reached" is skipped
RELAY_STATE_FILE = "relay_state.json"  # next to the pairing file: the relay that worked + quota cooldowns
NTFY_CODE_MESSAGE_QUOTA = 42908  # ntfy error code: daily message quota reached (per visitor IP)

# Message economy (SPEC v1.1): the TV publishes `awaiting_confirmation` only when the person has
# not answered within 4 s, so a quick "Allow" costs two relay messages instead of three. tvctl
# prints the waiting hint after the same delay on its own clock, so what the user sees is unchanged.
CONFIRM_HINT_AFTER = 4.0
CONFIRMING_ACTIONS = frozenset({
    "screenshot", "key", "text", "launch_app", "open_url", "disable_app", "enable_app", "install_apk",
    "set_setting", "shell", "pull", "push", "set_boot_app",
})

WAITING_MESSAGE = "Waiting for confirmation on the TV — press Allow with the remote…"

KEY_NAMES = (
    "HOME", "BACK", "UP", "DOWN", "LEFT", "RIGHT", "CENTER", "ENTER", "VOLUME_UP", "VOLUME_DOWN",
    "MUTE", "PLAY_PAUSE", "PLAY", "PAUSE", "STOP", "NEXT", "PREVIOUS", "REWIND", "FAST_FORWARD",
    "MENU", "SETTINGS", "TV_INPUT", "SLEEP", "WAKEUP",
)

USER_AGENT = f"tvctl/{__version__}"


class TvctlError(Exception):
    """A local problem (bad input, no pairing, relay unreachable). Maps to exit code 3."""


class DecryptError(Exception):
    """The body is not a valid message for this key/direction. Such messages are ignored."""


# --------------------------------------------------------------------------------------
# Crypto: AES-256-GCM, key = SHA-256("ctv1-key|" || secret), AAD = direction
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
    return hashlib.sha256(KEY_LABEL + secret).digest()


def encrypt(key: bytes, direction: str, plaintext: bytes, nonce: bytes | None = None) -> str:
    """Return the wire body base64url(nonce || ciphertext || tag). ``nonce`` is only for tests."""
    if direction not in (DIR_COMMAND, DIR_RESULT):
        raise ValueError("direction must be 'c' or 'r'")
    if nonce is None:
        nonce = secrets.token_bytes(NONCE_LEN)
    if len(nonce) != NONCE_LEN:
        raise ValueError("nonce must be 12 bytes")
    sealed = AESGCM(key).encrypt(nonce, plaintext, direction.encode("utf-8"))
    return b64url_encode(nonce + sealed)


def decrypt(key: bytes, direction: str, wire: str) -> bytes:
    """Inverse of :func:`encrypt`. Raises DecryptError on any malformed or forged input."""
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


def encode_message(key: bytes, direction: str, obj: dict) -> str:
    """JSON object -> encrypted wire body."""
    plaintext = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return encrypt(key, direction, plaintext)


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
# Pairing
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
            raise TvctlError(f"invalid relay URL {url!r} (expected https://host[:port])")
        if url not in out:
            out.append(url)
    if not out:
        raise TvctlError("the relay list is empty")
    return tuple(out)


def parse_relay_list(text: str) -> tuple[str, ...]:
    """``"https://a, https://b"`` -> ("https://a", "https://b")."""
    return normalize_relays(text.split(","))


@dataclass(frozen=True, init=False, repr=False)
class Pairing:
    topic: str
    secret: bytes
    #: Ordered relay list (SPEC v1.1); the TV subscribes to all of them, we publish to the first that works.
    relays: tuple[str, ...]

    def __init__(self, topic: str, secret: bytes, relays: Iterable[str] | None = None,
                 relay: str | None = None):
        object.__setattr__(self, "topic", topic)
        object.__setattr__(self, "secret", secret)
        if relay is not None:  # one explicit relay (a self-hosted ntfy): use only that one
            chosen: Iterable[str] = (relay,)
        else:
            chosen = tuple(relays or ()) or DEFAULT_RELAYS
        object.__setattr__(self, "relays", normalize_relays(chosen))

    @property
    def relay(self) -> str:
        """The primary relay (first of ``relays``); kept for tools written against v1.0."""
        return self.relays[0]

    @property
    def key(self) -> bytes:
        return derive_key(self.secret)

    def __repr__(self) -> str:  # never leak the secret through a repr / traceback
        return f"Pairing(topic={self.topic!r}, relays={self.relays!r}, secret=<hidden>)"


def parse_pairing(text: str) -> Pairing:
    """Parse ``ctv1:<topic>:<secretBase64Url>``. Error messages never echo the input (it holds the secret)."""
    parts = text.strip().split(":")
    if len(parts) != 3 or parts[0] != PAIRING_PREFIX:
        raise TvctlError('pairing string must look like "ctv1:<topic>:<secret>" (copy it from the TV screen)')
    topic, secret_b64 = parts[1], parts[2]
    if not TOPIC_RE.match(topic):
        raise TvctlError("pairing string has an invalid topic (expected 'ctv' + 20 base32 characters)")
    try:
        secret = b64url_decode(secret_b64)
    except ValueError:
        raise TvctlError("pairing string has an invalid secret (not base64url)") from None
    if len(secret) != SECRET_LEN:
        raise TvctlError("pairing string has an invalid secret (expected 32 bytes)")
    return Pairing(topic=topic, secret=secret)


def pairing_path(override: str | None = None) -> str:
    return os.path.expanduser(override or os.environ.get("CTV_PAIRING_FILE") or DEFAULT_PAIRING_FILE)


def relay_state_path(pairing_file: str) -> str:
    """``relay_state.json`` next to the pairing file (the relay that worked last, quota cooldowns)."""
    return os.path.join(os.path.dirname(pairing_file) or ".", RELAY_STATE_FILE)


def save_pairing(pairing: Pairing, path: str) -> None:
    """Write the pairing file atomically, readable only by the current user (0600, dir 0700)."""
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, mode=0o700, exist_ok=True)
    data = {
        "v": PROTOCOL_VERSION,
        "topic": pairing.topic,
        "secret": b64url_encode(pairing.secret),
        "relay": pairing.relay,  # primary relay, for readers written against v1.0
        "relays": list(pairing.relays),
        "paired_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    fd, tmp = tempfile.mkstemp(prefix=".pairing-", dir=directory)  # mkstemp creates the file 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
            fh.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    os.chmod(path, 0o600)


def load_pairing(path: str) -> Pairing:
    if not os.path.exists(path):
        raise TvctlError(
            'not paired yet. Run: tvctl.py pair "ctv1:<topic>:<secret>" '
            "(the code shown on the TV Bridge screen)"
        )
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        topic = data["topic"]
        secret = b64url_decode(data["secret"])
        file_relays = data.get("relays")
        file_relay = data.get("relay")
    except (OSError, ValueError, KeyError, TypeError):
        raise TvctlError(f"pairing file {path} is unreadable; pair again") from None
    if not TOPIC_RE.match(topic) or len(secret) != SECRET_LEN:
        raise TvctlError(f"pairing file {path} is invalid; pair again")
    if os.name == "posix" and os.stat(path).st_mode & 0o077:
        os.chmod(path, 0o600)  # someone loosened the permissions; tighten them again
    return Pairing(topic=topic, secret=secret, relays=relays_for(file_relays, file_relay))


def relays_for(file_relays: Any = None, file_relay: Any = None, env: dict | None = None) -> tuple[str, ...]:
    """The relay list to use, by precedence: $CTV_RELAYS (comma-separated), $CTV_RELAY (one relay),
    "relays" in pairing.json, a non-default "relay" in pairing.json (a self-hosted ntfy, used alone),
    else DEFAULT_RELAYS. A pairing.json from v1.0 only says "relay": "https://ntfy.sh" and so gets
    the default list, i.e. the ntfy.envs.net fallback."""
    env = os.environ if env is None else env
    if (env.get("CTV_RELAYS") or "").strip():
        return parse_relay_list(env["CTV_RELAYS"])
    if (env.get("CTV_RELAY") or "").strip():
        return normalize_relays((env["CTV_RELAY"],))
    if isinstance(file_relays, list) and file_relays:
        if not all(isinstance(u, str) for u in file_relays):
            raise TvctlError('"relays" in the pairing file must be a list of URLs')
        return normalize_relays(file_relays)
    if isinstance(file_relay, str) and file_relay.strip() and file_relay.rstrip("/") != DEFAULT_RELAY:
        return normalize_relays((file_relay,))
    return DEFAULT_RELAYS


# --------------------------------------------------------------------------------------
# Relay (ntfy.sh) over plain urllib
# --------------------------------------------------------------------------------------


class RelayError(Exception):
    """HTTP or network failure talking to the relay."""

    def __init__(self, message: str, status: int | None = None, retry_after: float | None = None,
                 code: int | None = None):
        super().__init__(message)
        self.status = status
        self.retry_after = retry_after
        self.code = code  # ntfy's own error code from the JSON body (e.g. 42908 = daily message quota)

    @property
    def retryable(self) -> bool:
        # 429 = rate limited (on ntfy.sh, per source IP), 5xx = server trouble, None = network error.
        return self.status is None or self.status == 429 or self.status >= 500

    @property
    def quota_exhausted(self) -> bool:
        """The relay's daily message quota for our IP is used up: retrying it soon is pointless."""
        return self.status == 429 and self.code == NTFY_CODE_MESSAGE_QUOTA


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """The relay never redirects; a redirect could only point a download somewhere else."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)


_OPENER = urllib.request.build_opener(_NoRedirects)  # otherwise like urlopen (proxies from the env)


def _http(method: str, url: str, data: bytes | None = None, headers: dict | None = None,
          timeout: float = 20.0, max_bytes: int | None = None, deadline: float | None = None) -> bytes:
    """One HTTP request; returns the body or raises RelayError.

    ``timeout`` applies to each socket operation. ``deadline`` (a time.monotonic() value) also
    bounds the whole download: the body is read in chunks and abandoned once it passes, so a
    server that keeps trickling bytes cannot hold us up.
    """
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("User-Agent", USER_AGENT)
    for name, value in (headers or {}).items():
        req.add_header(name, value)
    if deadline is not None:
        timeout = max(0.1, min(timeout, deadline - time.monotonic()))
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            if max_bytes is None and deadline is None:
                return resp.read()
            limit = max_bytes if max_bytes is not None else sys.maxsize
            chunks, total = [], 0
            while True:
                if deadline is not None and time.monotonic() > deadline:
                    raise RelayError(f"download from {url} did not finish in time")
                chunk = resp.read1(64 * 1024)  # returns after one socket read, unlike read(n)
                if not chunk:
                    return b"".join(chunks)
                chunks.append(chunk)
                total += len(chunk)
                if total > limit:
                    raise RelayError(f"response from {url} is larger than {max_bytes} bytes", status=resp.status)
    except urllib.error.HTTPError as exc:
        detail, code = "", None
        try:
            body = json.loads(exc.read().decode("utf-8", "replace"))
            detail = str(body.get("error", ""))
            code = body.get("code") if isinstance(body.get("code"), int) else None
        except Exception:  # noqa: BLE001 - the error body is optional decoration
            pass
        retry_after = None
        if exc.headers and exc.headers.get("Retry-After", "").isdigit():
            retry_after = float(exc.headers["Retry-After"])
        msg = f"HTTP {exc.code} from relay" + (f": {detail}" if detail else "")
        raise RelayError(msg, status=exc.code, retry_after=retry_after, code=code) from None
    except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise RelayError(f"network error talking to relay: {reason}") from None


class Relay:
    """ntfy.sh access for one paired topic. ``channel`` is "c" (commands) or "r" (results)."""

    def __init__(self, base_url: str, topic: str, *, publish_attempts: int = 10):
        self.base_url = base_url.rstrip("/")
        self.topic = topic
        self.publish_attempts = publish_attempts
        self._file_prefix = f"{self.base_url}/file/"

    def topic_url(self, channel: str) -> str:
        return f"{self.base_url}/{self.topic}-{channel}"

    def publish(self, channel: str, body: str, attempts: int | None = None, time_left: float | None = None) -> dict:
        """Publish an encrypted body; long bodies are PUT as an attachment named ``<channel>.bin``.

        Retries rate limits / network errors up to ``attempts`` times (default: ``publish_attempts``):
        on shared cloud egress IPs ntfy.sh answers 429 now and then, and a retry usually leaves
        through another IP and succeeds. A "daily message quota reached" answer is not retried
        here (the next relay of the pool is the right retry). Each attempt waits for the relay's
        answer at most PUBLISH_READ_TIMEOUT (ATTACHMENT_PUT_TIMEOUT for a file), and no longer than
        ``time_left`` seconds when given (what remains of the pool's budget).
        """
        data = body.encode("ascii")
        if len(data) > ATTACHMENT_THRESHOLD:
            method, headers, timeout = "PUT", {"Filename": f"{channel}.bin"}, ATTACHMENT_PUT_TIMEOUT
        else:
            method, headers, timeout = "POST", {"Content-Type": "text/plain"}, PUBLISH_READ_TIMEOUT
        if time_left is not None:
            timeout = max(1.0, min(timeout, time_left))
        headers["X-Firebase"] = "no"  # no need to forward ciphertext to Google FCM
        attempts = attempts or self.publish_attempts
        delay = 0.5
        for attempt in range(1, attempts + 1):
            try:
                reply = _http(method, self.topic_url(channel), data=data, headers=headers, timeout=timeout)
                return json.loads(reply.decode("utf-8") or "{}")
            except RelayError as exc:
                if not exc.retryable or exc.quota_exhausted or attempt == attempts:
                    raise
                # Retry-After can be hours for a daily quota; another egress IP may still work, so cap it.
                time.sleep(min(delay, exc.retry_after or delay))
                delay = min(delay * 1.5, 4.0)
            except ValueError:
                return {}  # published, but the reply was not JSON; nothing we need from it
        raise AssertionError("unreachable")

    def poll(self, channel: str, since: str | int) -> list[dict]:
        """Cached messages of a topic since a unix timestamp / message id / duration."""
        qs = urllib.parse.urlencode({"poll": "1", "since": str(since)})
        raw = _http("GET", f"{self.topic_url(channel)}/json?{qs}", timeout=20)
        return list(_parse_ndjson(raw.decode("utf-8", "replace").splitlines()))

    def stream(self, channel: str, since: str | int, read_timeout: float = 90.0) -> Iterator[dict]:
        """Long-lived JSON stream (used by the TV side / fake_tv.py). ntfy sends keepalives every ~45 s."""
        qs = urllib.parse.urlencode({"since": str(since)})
        req = urllib.request.Request(f"{self.topic_url(channel)}/json?{qs}")
        req.add_header("User-Agent", USER_AGENT)
        try:
            resp = urllib.request.urlopen(req, timeout=read_timeout)
        except urllib.error.HTTPError as exc:
            raise RelayError(f"HTTP {exc.code} from relay", status=exc.code) from None
        except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
            raise RelayError(f"network error talking to relay: {getattr(exc, 'reason', exc)}") from None
        with resp:
            while True:
                try:
                    line = resp.readline()
                except (http.client.HTTPException, OSError) as exc:
                    raise RelayError(f"stream broken: {exc}") from None
                if not line:
                    raise RelayError("stream closed by relay")
                yield from _parse_ndjson([line.decode("utf-8", "replace")])

    def is_relay_file_url(self, url: str) -> bool:
        """``<relay>/file/<id>[.ext]``: how ntfy serves files uploaded to it (and nothing else)."""
        return url.startswith(self._file_prefix) and bool(ATTACHMENT_FILE_RE.match(url[len(self._file_prefix):]))

    def fetch_body(self, event: dict, time_left: float | None = None) -> str | None:
        """The encrypted body of an ntfy message event: the attachment if any, else ``message``.

        Anyone who learned the topic can post to it, also with ``Attach: <any url>``. So only files
        uploaded to the relay itself are downloaded (never e.g. a streaming endpoint), only when
        their announced size is one the TV could have sent, without following redirects, and
        within ATTACHMENT_DEADLINE (or ``time_left``, if shorter) seconds.
        """
        attachment = event.get("attachment")
        if isinstance(attachment, dict) and attachment.get("url"):
            url = str(attachment["url"])
            if not self.is_relay_file_url(url):
                return None
            size = attachment.get("size")
            if not isinstance(size, int) or isinstance(size, bool) or not 0 < size <= MAX_ATTACHMENT_BYTES:
                return None
            budget = ATTACHMENT_DEADLINE if time_left is None else max(1.0, min(ATTACHMENT_DEADLINE, time_left))
            raw = _http("GET", url, timeout=DOWNLOAD_READ_TIMEOUT, max_bytes=MAX_ATTACHMENT_BYTES,
                        deadline=time.monotonic() + budget)
            return raw.decode("ascii", "replace").strip()
        message = event.get("message")
        return message if isinstance(message, str) else None


def _parse_ndjson(lines: list[str]) -> Iterator[dict]:
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            yield obj


class RelayPool:
    """The ordered relay list of a pairing (SPEC v1.1): same ``publish`` / ``poll`` / ``fetch_body``
    interface as :class:`Relay`, but a publish goes to the first relay that accepts it (HTTP 429,
    5xx, 413 and network errors move on to the next one; the one that worked is remembered for
    the session), and polls cover the relay published to on every round and the other relays
    every ``SECONDARY_POLL_EVERY``-th round. Events returned by ``poll`` remember the relay they
    came from (``event["_relay"]``) so ``fetch_body`` downloads attachments from the right host.
    """

    def __init__(self, base_urls: Iterable[str], topic: str, *, notice: Callable[[str], None] | None = None,
                 clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
                 state_file: str | None = None):
        self.relays = [Relay(url, topic) for url in normalize_relays(base_urls)]
        self.active = self.relays[0]
        self.notice = notice  # one-line stderr notes ("relay X: quota; using Y"), optional
        self.clock, self.sleep = clock, sleep
        self.quota_until: dict[str, float] = {}  # base_url -> clock() until which it is skipped
        self.polls = 0
        # The relay that worked and the quota cooldowns outlive this process (each tvctl call is a
        # new process; without this every call would pay the failover again).
        self.state_file = state_file
        self._load_state()

    @classmethod
    def for_pairing(cls, pairing: Pairing, **kwargs) -> "RelayPool":
        return cls(pairing.relays, pairing.topic, **kwargs)

    @property
    def base_url(self) -> str:
        """The relay the last successful publish went to."""
        return self.active.base_url

    @property
    def base_urls(self) -> tuple[str, ...]:
        """Every relay of the list, in order (sent along in commands as ``relays``: the TV answers only there)."""
        return tuple(r.base_url for r in self.relays)

    def _load_state(self) -> None:
        if not self.state_file:
            return
        try:
            with open(self.state_file, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            return
        if not isinstance(data, dict):
            return
        by_url = {r.base_url: r for r in self.relays}
        active = data.get("active")
        if isinstance(active, str) and active in by_url:
            self.active = by_url[active]
        quota = data.get("quota_until")
        if isinstance(quota, dict):
            now_wall, now = time.time(), self.clock()
            for url, until in quota.items():
                if url in by_url and isinstance(until, (int, float)) and not isinstance(until, bool) and until > now_wall:
                    self.quota_until[url] = now + min(float(until) - now_wall, QUOTA_COOLDOWN)

    def _save_state(self) -> None:
        if not self.state_file:
            return
        now_wall, now = time.time(), self.clock()
        data = {
            "active": self.active.base_url,
            "quota_until": {url: now_wall + (until - now) for url, until in self.quota_until.items() if until > now},
        }
        try:
            directory = os.path.dirname(self.state_file) or "."
            os.makedirs(directory, mode=0o700, exist_ok=True)
            fd, tmp = tempfile.mkstemp(prefix=".relay_state-", dir=directory)  # created 0600
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh)
            os.replace(tmp, self.state_file)
        except OSError:
            pass  # a convenience only; the next call simply rediscovers the working relay

    def topic_url(self, channel: str) -> str:
        return self.active.topic_url(channel)

    def _say(self, message: str) -> None:
        if self.notice:
            self.notice(message)

    def order(self) -> list[Relay]:
        """Publish order: the relay that worked last, then the list order."""
        return [self.active] + [r for r in self.relays if r is not self.active]

    def _usable(self) -> list[Relay]:
        now = self.clock()
        fresh = [r for r in self.order() if self.quota_until.get(r.base_url, 0.0) <= now]
        return fresh or self.order()  # all in quota cooldown: try them anyway rather than nothing

    def publish(self, channel: str, body: str) -> dict:
        """Publish to the first relay that accepts the message; raises RelayError when none does.

        One attempt per relay per pass (the next relay is the retry), each capped to what is left
        of PUBLISH_BUDGET, so a relay that hangs cannot stall the failover for minutes."""
        deadline = self.clock() + PUBLISH_BUDGET
        delay = 1.0
        errors: dict[str, str] = {}
        first_pass = True
        while True:
            for relay in self._usable():
                time_left = deadline - self.clock()
                if time_left <= 0 and not first_pass:
                    break
                try:
                    reply = relay.publish(channel, body, attempts=POOL_ATTEMPTS_PER_RELAY, time_left=max(time_left, 1.0))
                except RelayError as exc:
                    errors[relay.base_url] = str(exc)
                    if exc.quota_exhausted:
                        self.quota_until[relay.base_url] = self.clock() + QUOTA_COOLDOWN
                        self._save_state()
                    self._say(f"relay {relay.base_url}: {exc}")
                    continue
                if relay is not self.active:
                    self._say(f"using relay {relay.base_url}")
                    self.active = relay
                    self._save_state()
                return reply
            first_pass = False
            if self.clock() + delay > deadline:
                raise RelayError("no relay accepted the message: " + "; ".join(f"{u}: {e}" for u, e in errors.items()),
                                 status=429 if all("429" in e for e in errors.values()) else None)
            self.sleep(delay)
            delay = min(delay * 2, 5.0)

    def poll(self, channel: str, since: str | int, *, all_relays: bool = False) -> list[dict]:
        """Messages since ``since`` from the active relay, plus the others every 3rd call (or all)."""
        self.polls += 1
        others = all_relays or self.polls % SECONDARY_POLL_EVERY == 0
        targets = [r for r in self.order() if others or r is self.active]
        events: list[dict] = []
        errors: list[RelayError] = []
        for relay in targets:
            try:
                batch = relay.poll(channel, since)
            except RelayError as exc:
                errors.append(exc)
                continue
            for event in batch:
                event["_relay"] = relay
            events.extend(batch)
        if errors and len(errors) == len(targets):
            raise errors[0]
        return events

    def fetch_body(self, event: dict, time_left: float | None = None) -> str | None:
        relay = event.get("_relay")
        if not isinstance(relay, Relay):
            relay = self.active
        return relay.fetch_body(event, time_left)

    def is_relay_file_url(self, url: str) -> bool:
        return any(r.is_relay_file_url(url) for r in self.relays)


# --------------------------------------------------------------------------------------
# Sending a command and waiting for its result
# --------------------------------------------------------------------------------------


def build_command(action: str, args: dict | None = None, *, now_ms: int | None = None,
                  command_id: str | None = None, device: dict | None = None,
                  relays: Iterable[str] | None = None) -> dict:
    """``device`` (``{"host": ..., "port": ...}`` from :func:`parse_device`) targets another LAN device.
    ``relays`` (v1.1): the relays this side polls for the result; the TV then never answers on a
    relay we do not read (a v1.0 TV ignores the field)."""
    cmd = {
        "v": PROTOCOL_VERSION,
        "id": command_id or str(uuid.uuid4()),
        "ts": int(time.time() * 1000) if now_ms is None else now_ms,
        "action": action,
        "args": args or {},
    }
    if device is not None:
        cmd["device"] = {"host": device["host"], "port": device["port"]}
    if relays:
        cmd["relays"] = [str(u) for u in relays]
    return cmd


def is_private_lan_ipv4(host: str) -> bool:
    """True for 10/8, 172.16/12, 192.168/16 and 169.254/16 in strict dotted-decimal form (no leading
    zeros, so octal / decimal / hex spellings, hostnames and IPv6 are all refused, as on the TV)."""
    m = DOTTED_DECIMAL_RE.fullmatch(host)  # fullmatch: "$" alone would accept a trailing newline
    if not m:
        return False
    a, b, c, d = (int(x) for x in m.groups())
    if max(a, b, c, d) > 255:
        return False
    return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or (a == 169 and b == 254)


def parse_device(text: str) -> dict:
    """``"192.168.0.67"`` or ``"192.168.0.67:5555"`` -> ``{"host": ..., "port": ...}``; TvctlError otherwise."""
    text = text.strip()
    host, sep, port_text = text.partition(":")
    port = DEFAULT_ADB_PORT
    if sep:
        _require(port_text.isdigit() and port_text == str(int(port_text)), f"invalid port in --device {text!r}")
        port = int(port_text)
    _require(is_private_lan_ipv4(host),
             f"--device must be a private LAN IPv4 address such as 192.168.0.67[:5555], got {text!r}")
    _require(REMOTE_PORT_MIN <= port <= REMOTE_PORT_MAX, f"--device port must be {REMOTE_PORT_MIN}..{REMOTE_PORT_MAX}")
    return {"host": host, "port": port}


def _remote_path(path: str) -> str:
    """A file path on the device: absolute, printable ASCII, no ``..``, not a directory."""
    _require(bool(path) and len(path) <= REMOTE_PATH_MAX_LEN, "path must be 1..1024 characters")
    _require(path.startswith("/"), "path must be absolute (start with /)")
    _require(all(0x20 <= ord(ch) <= 0x7E for ch in path), "path may only contain printable ASCII characters")
    _require(not path.endswith("/") and ".." not in path.split("/"), "path must name a file and not contain '..'")
    return path


def _push_path(path: str) -> str:
    """A ``push`` destination: :func:`_remote_path` plus the TV's denylist, so a bad path never leaves here."""
    _remote_path(path)
    p = path.lower()
    for d in PUSH_DENIED_DIRS:
        _require(not (p == d or p.startswith(d + "/")), f"push never writes under {d} (protected system area)")
    for prefix in PUSH_DENIED_PREFIXES:
        _require(not p.startswith(prefix), f"push never writes to {prefix}* (boot-critical)")
    return path


def wait_for_result(pairing: Pairing, relay: "Relay | RelayPool", command_id: str, sent_at: float, timeout: float,
                    on_status: Callable[[str], None] | None = None,
                    sleep: Callable[[float], None] = time.sleep,
                    clock: Callable[[], float] = time.time,
                    confirm_hint_after: float | None = None) -> dict | None:
    """Poll ``<topic>-r`` until the final result for ``command_id`` arrives; None on timeout.

    ``sent_at`` (taken just before publishing) only sets the poll window ``since=sent_at - 5``;
    the ``timeout`` counts from now, i.e. after the publish (and its rate-limit retries) succeeded.
    ``on_status`` receives "awaiting_confirmation" (once) and "slow" (once, if the TV has not
    answered at all after 20 s) so the caller can tell the user what is going on.
    ``confirm_hint_after``: for actions that may ask on the TV, report "awaiting_confirmation" on
    our own clock after this many seconds without a final result. The TV (v1.1) only sends the
    announcement when nobody has answered its dialog for 4 s, to save relay messages; a quick
    Allow therefore produces no announcement at all, and the hint is given at most once either way.
    """
    key = pairing.key
    since = int(sent_at) - 5
    started = clock()
    deadline = started + timeout
    handled: set[tuple] = set()  # (relay, ntfy message id) already looked at (each poll returns the whole window)
    failures: dict[tuple, int] = {}  # attachment downloads that failed, per message
    heard_from_tv = slow_reported = announced = False

    def announce() -> None:
        nonlocal announced
        if not announced and on_status:
            announced = True
            on_status("awaiting_confirmation")

    while True:
        try:
            events = relay.poll(DIR_RESULT, since)
        except RelayError as exc:
            if not exc.retryable:
                raise TvctlError(str(exc)) from None
            events = []  # transient (rate limit / network): just try again on the next round
        # Look at the whole batch before returning: ntfy orders messages by their 1-second timestamp,
        # so an awaiting_confirmation and the final result sent in the same second can come back in
        # either order, and the announcement must still be reported.
        final = None
        for event in events:
            msg_id = event.get("id")
            msg_key = (getattr(event.get("_relay"), "base_url", None), msg_id)
            if event.get("event") != "message" or not msg_id or msg_key in handled:
                continue
            try:
                body = relay.fetch_body(event, time_left=deadline - clock())
            except RelayError:
                # Retry on the next poll (a network blip), but not forever: a message whose
                # attachment keeps failing is not allowed to eat the time of every poll.
                failures[msg_key] = failures.get(msg_key, 0) + 1
                if failures[msg_key] < 2:
                    continue
                body = None
            handled.add(msg_key)
            if not body:
                continue
            try:
                result = decode_message(key, DIR_RESULT, body)
            except DecryptError:
                continue  # not ours / forged / other pairing: silently ignored
            if result.get("id") != command_id:
                continue  # result of another command
            heard_from_tv = True
            if result.get("status") == "awaiting_confirmation":
                announce()
            elif final is None:
                final = result
        if final is not None:
            return final
        now = clock()
        if now >= deadline:
            return None
        if confirm_hint_after is not None and now - started >= confirm_hint_after:
            announce()
        if not heard_from_tv and not slow_reported and now - started >= 20 and on_status:
            slow_reported = True
            on_status("slow")
        sleep(min(POLL_INTERVAL, max(0.0, deadline - now)))


def send_command(pairing: Pairing, action: str, args: dict | None = None, *, timeout: float = DEFAULT_TIMEOUT,
                 relay: "Relay | RelayPool | None" = None, on_status: Callable[[str], None] | None = None,
                 command: dict | None = None) -> dict:
    """Encrypt + publish a command, then wait for the TV's final result.

    On timeout returns a local ``{"status": "error", "error": "timeout ..."}`` result.
    ``command`` lets tests send a hand-made command (e.g. an old ``ts``).
    """
    relay = relay or RelayPool.for_pairing(pairing)
    cmd = command or build_command(action, args, relays=getattr(relay, "base_urls", None))
    sent_at = time.time()
    try:
        relay.publish(DIR_COMMAND, encode_message(pairing.key, DIR_COMMAND, cmd))
    except RelayError as exc:
        raise TvctlError(f"could not send the command: {exc}") from None
    # Every action on another device is confirmed on the TV (SPEC v1.1-B), shell_ro included.
    hint = CONFIRM_HINT_AFTER if (cmd.get("action") in CONFIRMING_ACTIONS or cmd.get("device")) else None
    result = wait_for_result(pairing, relay, cmd["id"], sent_at, timeout, on_status=on_status,
                             confirm_hint_after=hint)
    if result is None:
        return {
            "v": PROTOCOL_VERSION, "id": cmd["id"], "status": "error", "data": {},
            "error": f"timeout: no answer from the TV within {timeout:g} s "
                     "(is the TV on and the TV Bridge app running?)",
        }
    return result


def exit_code_for(result: dict) -> int:
    status = result.get("status")
    if status == "ok":
        return EXIT_OK
    if status == "denied":
        return EXIT_DENIED
    return EXIT_ERROR  # error, expired, timeout, anything unexpected


# --------------------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------------------


class _Parser(argparse.ArgumentParser):
    """argparse exits with 2 on bad usage, which would collide with "denied"; use 3 instead."""

    def error(self, message: str):  # type: ignore[override]
        self.print_usage(sys.stderr)
        self.exit(EXIT_ERROR, f"{self.prog}: error: {message}\n")


def _require(cond: bool, message: str) -> None:
    if not cond:
        raise TvctlError(message)


def _https_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    _require(parsed.scheme == "https" and bool(parsed.netloc), "URL must start with https://")
    _require(not any(ch.isspace() or ord(ch) < 32 for ch in url), "URL must not contain spaces or control characters")
    return url


def _download_url(url: str) -> str:
    """A URL the TV downloads from itself (install, push): https on port 443 from a public host, like
    the TV's own rule, so the TV is never asked to fetch from (= probe) the home network."""
    _https_url(url)
    parsed = urllib.parse.urlsplit(url)
    _require(parsed.username is None and parsed.password is None, "the URL must not contain a user name or password")
    try:
        port = parsed.port
    except ValueError:
        raise TvctlError("invalid port in the URL") from None
    _require(port in (None, 443), "the TV only downloads from port 443")
    host = (parsed.hostname or "").lower()
    _require(bool(host), "URL has no host")
    _require(host != "localhost" and not host.endswith((".localhost", ".local", ".home.arpa")),
             f"the TV only downloads from public hosts, not from {host}")
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return url  # a host name (the TV also refuses names that resolve to private addresses)
    _require(addr.is_global and not addr.is_multicast,
             f"the TV only downloads from public hosts, not from {host} (a private, loopback or link-local address)")
    return url


def _package(name: str) -> str:
    _require(bool(PACKAGE_RE.match(name)), f"invalid package name {name!r}")
    return name


def build_parser() -> argparse.ArgumentParser:
    p = _Parser(prog="tvctl.py", description="Control a paired Android TV through the TV Bridge app.")
    p.add_argument("--timeout", type=float, help="seconds to wait for the TV (default 90, screenshot/install 180)")
    p.add_argument("--pairing-file", help=f"pairing file (default {DEFAULT_PAIRING_FILE} or $CTV_PAIRING_FILE)")
    p.add_argument("--device", metavar="IP[:PORT]",
                   help="run shell, shell-ro, install, pull or push on another device on the TV's LAN "
                        "(private IPv4, default port 5555); the TV always asks first")
    p.add_argument("--version", action="version", version=f"tvctl.py {__version__}")
    sub = p.add_subparsers(dest="cmd", metavar="COMMAND", parser_class=_Parser)
    sub.required = True

    s = sub.add_parser("pair", help='save the pairing string shown on the TV: "ctv1:<topic>:<secret>"')
    s.add_argument("pairing")
    sub.add_parser("ping", help="is the TV bridge alive? (read-only)")
    sub.add_parser("info", help="model, Android version, storage, RAM, foreground app (read-only)")
    s = sub.add_parser("apps", help="list installed apps (read-only)")
    s.add_argument("--system", action="store_true", help="include system apps")
    s = sub.add_parser("screenshot", help="screenshot of the TV (asks on the TV unless Trusted mode is on)")
    s.add_argument("-o", "--output", default="screen.png", help="PNG output path (default screen.png)")
    s = sub.add_parser("key", help="press a remote key (asks on the TV unless Trusted mode is on)")
    s.add_argument("key", help="|".join(KEY_NAMES))
    s.add_argument("--times", type=int, default=1, help="1..10 (default 1)")
    s = sub.add_parser("text", help="type text into the focused field (asks on the TV unless Trusted mode is on)")
    s.add_argument("text")
    s = sub.add_parser("launch", help="launch an app by package name (asks on the TV unless Trusted mode is on)")
    s.add_argument("package")
    s = sub.add_parser("url", help="open an https:// URL (asks on the TV unless Trusted mode is on)")
    s.add_argument("url")
    s = sub.add_parser("disable", help="disable an app for the user (asks on the TV unless Trusted mode is on)")
    s.add_argument("package")
    s = sub.add_parser("enable", help="re-enable an app (asks on the TV unless Trusted mode is on)")
    s.add_argument("package")
    s = sub.add_parser("install", help="install an APK from an https:// URL (asks on the TV unless Trusted mode is on)")
    s.add_argument("url")
    s.add_argument("--sha256", help="expected SHA-256 of the APK (hex)")
    s = sub.add_parser("setting", help="settings put <namespace> <key> <value> (asks on the TV unless Trusted mode is on)")
    s.add_argument("namespace", choices=["system", "secure", "global"])
    s.add_argument("key")
    s.add_argument("value")
    s = sub.add_parser("boot-app", help="v1.3: app to open every time the TV starts or wakes up ('' = none; no arg = show)")
    s.add_argument("package", nargs="?")
    s = sub.add_parser("shell-ro", help="read-only shell command from the allowlist (no confirmation)")
    s.add_argument("command")
    s = sub.add_parser("shell", help="any shell command (asks on the TV unless Trusted mode is on; destructive ones are refused)")
    s.add_argument("command")
    s = sub.add_parser("pull", help="copy a file from the TV (or --device) to this machine (asks on the TV unless Trusted mode is on)")
    s.add_argument("remote_path", help="absolute path on the device")
    s.add_argument("-o", "--output", required=True, help="local path to write the file to")
    s.add_argument("--max-bytes", type=int, default=MAX_PULL_BYTES, help="refuse files bigger than this (max 20 MiB)")
    s = sub.add_parser("push", help="download an https:// URL on the TV and copy it to a path on the TV (or --device)")
    s.add_argument("url")
    s.add_argument("remote_path", help="absolute destination path on the device")
    s.add_argument("--sha256", help="expected SHA-256 of the file (hex)")
    return p


def command_from_args(ns: argparse.Namespace) -> tuple[str, dict, float]:
    """Validate CLI arguments and map them to (action, args, default timeout)."""
    c = ns.cmd
    if c in ("ping", "info"):
        return c, {}, DEFAULT_TIMEOUT
    if c == "apps":
        return "list_apps", {"system": bool(ns.system)}, DEFAULT_TIMEOUT
    if c == "screenshot":
        return "screenshot", {}, LONG_TIMEOUT
    if c == "key":
        key = ns.key.upper()
        _require(key in KEY_NAMES, f"unknown key {ns.key!r}; use one of: {', '.join(KEY_NAMES)}")
        _require(1 <= ns.times <= 10, "--times must be between 1 and 10")
        return "key", {"key": key, "times": ns.times}, DEFAULT_TIMEOUT
    if c == "text":
        _require(0 < len(ns.text) <= 200, "text must be 1..200 characters")
        return "text", {"text": ns.text}, DEFAULT_TIMEOUT
    if c == "launch":
        return "launch_app", {"package": _package(ns.package)}, DEFAULT_TIMEOUT
    if c == "url":
        return "open_url", {"url": _https_url(ns.url)}, DEFAULT_TIMEOUT
    if c in ("disable", "enable"):
        return f"{c}_app", {"package": _package(ns.package)}, DEFAULT_TIMEOUT
    if c == "install":
        args = {"url": _download_url(ns.url)}
        if ns.sha256:
            _require(bool(SHA256_RE.match(ns.sha256)), "--sha256 must be 64 hex characters")
            args["sha256"] = ns.sha256.lower()
        return "install_apk", args, LONG_TIMEOUT
    if c == "setting":
        _require(bool(SETTING_RE.match(ns.key)), "setting key may only contain A-Z a-z 0-9 _ . : -")
        _require(bool(SETTING_RE.match(ns.value)), "setting value may only contain A-Z a-z 0-9 _ . : -")
        return "set_setting", {"namespace": ns.namespace, "key": ns.key, "value": ns.value}, DEFAULT_TIMEOUT
    if c == "boot-app":
        if ns.package is None:
            return "set_boot_app", {}, DEFAULT_TIMEOUT
        return "set_boot_app", {"package": _package(ns.package) if ns.package else ""}, DEFAULT_TIMEOUT
    if c in ("shell-ro", "shell"):
        _require(bool(ns.command.strip()), "command must not be empty")
        return ("shell_ro" if c == "shell-ro" else "shell"), {"cmd": ns.command}, DEFAULT_TIMEOUT
    if c == "pull":
        _require(1 <= ns.max_bytes <= MAX_PULL_BYTES, f"--max-bytes must be 1..{MAX_PULL_BYTES} (20 MiB)")
        return "pull", {"path": _remote_path(ns.remote_path), "max_bytes": ns.max_bytes}, LONG_TIMEOUT
    if c == "push":
        args = {"url": _download_url(ns.url), "path": _push_path(ns.remote_path)}
        if ns.sha256:
            _require(bool(SHA256_RE.match(ns.sha256)), "--sha256 must be 64 hex characters")
            args["sha256"] = ns.sha256.lower()
        return "push", args, LONG_TIMEOUT
    raise TvctlError(f"unknown command {c!r}")


def _print_status(kind: str) -> None:
    if kind == "awaiting_confirmation":
        print(WAITING_MESSAGE, file=sys.stderr, flush=True)
    elif kind == "slow":
        print("Still waiting for the TV (is it switched on and is TV Bridge running?)…",
              file=sys.stderr, flush=True)


def _save_screenshot(result: dict, path: str) -> dict:
    """Write data.png_b64 to ``path``; return a copy of the result without the big base64 blob."""
    data = result.get("data") if isinstance(result.get("data"), dict) else {}
    png_b64 = data.get("png_b64")
    if not isinstance(png_b64, str) or not png_b64:
        return {**result, "status": "error", "error": "screenshot result has no data.png_b64"}
    try:
        png = base64.b64decode(png_b64, validate=True)
    except (binascii.Error, ValueError):
        return {**result, "status": "error", "error": "screenshot data.png_b64 is not valid base64"}
    try:
        with open(path, "wb") as fh:
            fh.write(png)
    except OSError as exc:
        raise TvctlError(f"cannot write {path}: {exc.strerror}") from None
    shown = {k: v for k, v in data.items() if k != "png_b64"}
    shown["saved_to"] = os.path.abspath(path)
    shown["png_bytes"] = len(png)
    if not png.startswith(b"\x89PNG\r\n\x1a\n"):
        shown["warning"] = "file does not look like a PNG"
    return {**result, "data": shown}


def _save_pulled_file(result: dict, path: str) -> dict:
    """Write data.file_b64 of a ``pull`` result to ``path``; return the result without the blob."""
    data = result.get("data") if isinstance(result.get("data"), dict) else {}
    blob = data.get("file_b64")
    if not isinstance(blob, str):
        return {**result, "status": "error", "error": "pull result has no data.file_b64"}
    try:
        content = base64.b64decode(blob, validate=True)
    except (binascii.Error, ValueError):
        return {**result, "status": "error", "error": "pull data.file_b64 is not valid base64"}
    if isinstance(data.get("sha256"), str) and hashlib.sha256(content).hexdigest() != data["sha256"].lower():
        return {**result, "status": "error", "error": "pulled file does not match the sha256 the TV reported"}
    try:
        with open(path, "wb") as fh:
            fh.write(content)
    except OSError as exc:
        raise TvctlError(f"cannot write {path}: {exc.strerror}") from None
    shown = {k: v for k, v in data.items() if k != "file_b64"}
    shown["saved_to"] = os.path.abspath(path)
    shown["bytes"] = len(content)
    return {**result, "data": shown}


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # never crash on a narrow terminal encoding
        try:
            stream.reconfigure(errors="backslashreplace")  # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass
    ns = build_parser().parse_args(argv)
    path = pairing_path(ns.pairing_file)
    try:
        if ns.cmd == "pair":
            pairing = parse_pairing(ns.pairing)
            save_pairing(pairing, path)
            print(f"Paired with TV topic {pairing.topic}. Saved to {path} (mode 600).")
            print("Test it with: tvctl.py ping")
            return EXIT_OK

        action, args, default_timeout = command_from_args(ns)
        timeout = ns.timeout if ns.timeout is not None else default_timeout
        _require(timeout > 0, "--timeout must be positive")
        device = None
        if ns.device:
            device = parse_device(ns.device)  # validated locally too: a bad address never leaves this machine
            _require(action in REMOTE_ACTIONS,
                     f"--device only works with shell, shell-ro, install, pull and push (not {ns.cmd})")
            print(f"ON DEVICE {device['host']}:{device['port']} (via the TV; it asks you to allow it unless Trusted mode is on)",
                  file=sys.stderr, flush=True)
        pairing = load_pairing(path)
        pool = RelayPool.for_pairing(pairing, notice=lambda msg: print(f"tvctl: {msg}", file=sys.stderr, flush=True),
                                     state_file=relay_state_path(path))
        command = build_command(action, args, device=device, relays=pool.base_urls)
        result = send_command(pairing, action, args, timeout=timeout, relay=pool, on_status=_print_status,
                              command=command)
        if action == "screenshot" and result.get("status") == "ok":
            result = _save_screenshot(result, ns.output)
        if action == "pull" and result.get("status") == "ok":
            result = _save_pulled_file(result, ns.output)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return exit_code_for(result)
    except TvctlError as exc:
        print(f"tvctl: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("tvctl: interrupted", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
