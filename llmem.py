#!/usr/bin/env python3
"""L.L memory code: one password-protected code that carries Leonardo's device connections
(TV Bridge pairings + ccmail pairing) into a new Claude session. NO secrets live in this file or repo.

  make:     python3 llmem.py make            (asks for a password; prints the LLM1: code)
  restore:  python3 llmem.py restore CODEFILE   (password from $LLMEM_PASS or a prompt)
  keys-make:     python3 llmem.py keys-make SRCDIR OUT.enc   (encrypts a folder of app signing keys)
  keys-restore:  python3 llmem.py keys-restore IN.enc DESTDIR (DESTDIR must be OUTSIDE the repository)

The code is gzip+JSON, encrypted with AES-256 (openssl, PBKDF2 600000 rounds). Without the password
it is useless. restore writes the files under ~/.config/ (mode 600) and unpacks the TV Bridge
command-line tool from memory/tvbridge-1.5.0-src.tgz to /home/user/tv-bridge if it is missing.
"""
import base64, getpass, gzip, json, os, subprocess, sys, tarfile

CONF = os.path.expanduser("~/.config")
# folder -> files to carry. ctv-cantatu2 (kept free) and other people's TVs are left out on purpose.
WHAT = {
    "ctv": ["pairing.json", "relay_state.json"],            # main Sony (Trusted)
    "ctv-sony2": ["pairing.json", "relay_state.json"],      # second Sony (BF1)
    "ctv-toshiba": ["pairing.json", "relay_state.json"],    # Toshiba
    "ctv-cantatu": ["pairing.json", "relay_state.json"],    # Canta Tu, code 1
    "ccmail": ["pairing.json", "ctl-state.json"],           # cccodroid mail + Canta Tu root line (ccctl)
    "ll-bridge": ["phone.json"],                            # L.L Bridge iPhone code + build drop topic
    "sony-ip": ["psk.json"],                                # main Sony IP control pre-shared key
}
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _ssl(args, data, pw):
    env = dict(os.environ, LLMEM_PW=pw)
    r = subprocess.run(["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "600000", "-salt",
                        "-pass", "env:LLMEM_PW"] + args, input=data, capture_output=True, env=env)
    if r.returncode != 0:
        sys.exit("wrong password or damaged code")
    return r.stdout


def make():
    pw = os.environ.get("LLMEM_PASS") or getpass.getpass("password for the code: ")
    if len(pw) < 12:
        sys.exit("password too short (12+ characters)")
    out = {}
    for d, files in WHAT.items():
        for f in files:
            p = os.path.join(CONF, d, f)
            if os.path.exists(p):
                out.setdefault(d, {})[f] = open(p, encoding="utf-8").read()
    blob = gzip.compress(json.dumps({"v": 1, "files": out}).encode(), 9)
    print("LLM1:" + base64.urlsafe_b64encode(_ssl([], blob, pw)).decode())
    print("included: " + ", ".join(sorted(out)), file=sys.stderr)


def restore(src):
    code = (sys.stdin.read() if src == "-" else open(src, encoding="utf-8").read())
    code = "".join(code.split())
    if not code.startswith("LLM1:"):
        sys.exit("that is not an LLM1: code")
    pw = os.environ.get("LLMEM_PASS") or getpass.getpass("password: ")
    data = json.loads(gzip.decompress(_ssl(["-d"], base64.urlsafe_b64decode(code[5:]), pw)))
    for d, files in data["files"].items():
        if d not in WHAT:
            continue
        os.makedirs(os.path.join(CONF, d), mode=0o700, exist_ok=True)
        for f, text in files.items():
            if f not in WHAT[d]:
                continue
            p = os.path.join(CONF, d, f)
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as h:
                h.write(text)
        print("restored", d)
    tool = "/home/user/tv-bridge/cli/tvctl.py"
    tgz = os.path.join(REPO, "memory", "tvbridge-1.5.0-src.tgz")
    if not os.path.exists(tool) and os.path.exists(tgz):
        with tarfile.open(tgz) as t:
            members = [m for m in t.getmembers() if m.name.startswith("tv-bridge/cli/") and m.isfile()
                       and ".." not in m.name]
            t.extractall("/home/user", members=members)
        print("unpacked the TV Bridge tool to", tool)
    print("done. Test with: python3 %s ping" % tool)


def keys_make(src, out):
    import io
    pw = os.environ.get("LLMEM_PASS") or getpass.getpass("password: ")
    if len(pw) < 12:
        sys.exit("password too short (12+ characters)")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        t.add(src, arcname="ll-keys")
    open(out, "wb").write(_ssl([], buf.getvalue(), pw))
    print("wrote", out, os.path.getsize(out), "bytes")


def keys_restore(src, dest):
    import io
    dest = os.path.abspath(dest)
    if dest.startswith(REPO + os.sep) or dest == REPO:
        sys.exit("refusing: signing keys must be unpacked OUTSIDE the repository (use your scratchpad)")
    pw = os.environ.get("LLMEM_PASS") or getpass.getpass("password: ")
    data = _ssl(["-d"], open(src, "rb").read(), pw)
    os.makedirs(dest, mode=0o700, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data)) as t:
        ok = [m for m in t.getmembers() if (m.isfile() or m.isdir()) and not m.name.startswith("/")
              and ".." not in m.name.split("/")]
        t.extractall(dest, members=ok)
    print("unpacked to", os.path.join(dest, "ll-keys"), "- read README.txt there")


if __name__ == "__main__":
    if len(sys.argv) >= 4 and sys.argv[1] == "keys-make":
        keys_make(sys.argv[2], sys.argv[3])
    elif len(sys.argv) >= 4 and sys.argv[1] == "keys-restore":
        keys_restore(sys.argv[2], sys.argv[3])
    elif len(sys.argv) >= 2 and sys.argv[1] == "make":
        make()
    elif len(sys.argv) >= 3 and sys.argv[1] == "restore":
        restore(sys.argv[2])
    else:
        sys.exit(__doc__)
