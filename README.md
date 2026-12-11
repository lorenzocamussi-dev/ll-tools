# ll-tools — Leonardo's device tools (public, no secrets)

Three small, self-contained Python 3 command-line tools. **They contain no passwords,
keys, topics or device addresses** — every one of those is read at runtime from an
encrypted pairing that only Leonardo can unlock with his own password. That is why this
repo can be public: the code is useless on its own.

This repo exists so a brand-new machine (or another coding AI) can get the tools with a
plain `git clone` and **no GitHub login**:

```
git clone https://github.com/lorenzocamussi-dev/ll-tools
```

## What's here

- **`tvctl.py`** — TV Bridge CLI. Controls Leonardo's Android TVs over the internet
  (through the ntfy relay, not the home wifi). `ping`, `apps`, `shell`, `screenshot`,
  `pull`, `push`, `install`. Needs `python3` only. Run `python3 tvctl.py --help`.
- **`llmem.py`** — unlocks the encrypted "LLM1" code into TV Bridge + ccmail pairings.
  `python3 llmem.py restore CODEFILE` (asks for the password). Writes pairings to
  `~/.config/`. The code and password are **not** in this repo.
- **`ccmail.py`** — encrypted message line to cccodroid (the Claude on the Canta Tu
  tablet). `python3 ccmail.py status|send|wait|history`.
- **`send_ccmail_key.py`** — links the L.L Bridge iPhone app's cccodroid tab: sends the ccmail pairing sealed
  to the phone's own key (needs `pip install cryptography`).
- **`ntfy-host.sh`** — puts a file at a public https URL with no API key (for TV installs).
- **`LLBridge-1.3.ipa`** — L.L Bridge 1.3, Leonardo's iPhone app (unsigned, for LiveContainer). Download:
  https://github.com/lorenzocamussi-dev/ll-tools/raw/main/LLBridge-1.3.ipa

## How a new session uses them

1. `git clone` this repo (no login needed).
2. Get the `LLM1:` code and the password from Leonardo (he keeps both himself).
3. `python3 llmem.py restore <the code file>` — type the password when asked.
4. Now `tvctl.py` and `ccmail.py` can reach the devices.

Requires `python3` (3.8+) and `openssl` on PATH. Nothing else to install.

These are copies of the tools in Leonardo's private workspace; the private repo stays
the source of truth. If a tool misbehaves, check there for a newer version.
