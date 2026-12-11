#!/bin/sh
# ntfy-host.sh FILE  ->  prints a public https:// URL for FILE, with NO API key.
#
# Uploads the file as an anonymous ntfy attachment and prints its download URL.
# A TV can then fetch it with:  tvctl.py install --sha256 <hash> <url>
# The URL self-expires after about 24 h, so there is nothing to clean up and no
# key to delete. envs.net caps an attachment at 15 MiB (plenty for a TV APK).
#
# Needs: curl, openssl, python3 (all already required by the other tools).
set -eu
f="${1:?usage: ntfy-host.sh FILE}"
[ -f "$f" ] || { echo "no such file: $f" >&2; exit 2; }
name=$(basename "$f")
topic="lltools-$(openssl rand -hex 8)"
curl -s --max-time 120 -T "$f" -H "Filename: $name" "https://ntfy.envs.net/$topic" \
  | python3 -c "import sys,json
u=json.load(sys.stdin).get('attachment',{}).get('url','')
sys.exit('ntfy returned no attachment URL') if not u.startswith('https://') else print(u)"
