#!/usr/bin/env python3
"""Checks an installed Sealstone extension against a build of the same commit.

    python3 -I extension/verify.py <installed extension folder> <files.txt from build.sh>

The installed folder is where the browser keeps it, e.g. on Chrome
~/.config/google-chrome/Default/Extensions/<id>/<version>_0 (Linux),
~/Library/Application Support/Google/Chrome/Default/Extensions/<id>/<version>_0
(macOS). Every file must match byte for byte, except what the store adds or
changes on its own: the _metadata/ folder, and in manifest.json the
"update_url" it adds and the "key" it drops. Exit status 0 only on a match.
"""
import hashlib
import json
import os
import sys

STORE_ONLY_KEYS = {"update_url", "key"}


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    root, listing = sys.argv[1], sys.argv[2]
    want = {}
    with open(listing, encoding="utf-8") as f:
        for line in f:
            digest, name = line.rstrip("\n").split("  ", 1)
            want[name] = digest
    have = {}
    for d, _, files in os.walk(root):
        for n in files:
            p = os.path.join(d, n)
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            if rel.startswith("_metadata/"):
                continue
            have[rel] = p
    bad = []
    for name in sorted(set(want) | set(have)):
        if name not in have:
            bad.append(f"missing   {name}")
        elif name not in want:
            bad.append(f"extra     {name}")
        elif name == "manifest.json":
            continue
        elif sha(have[name]) != want[name]:
            bad.append(f"different {name}")
    if "manifest.json" in have and "manifest.json" in want:
        # Compared without the store's own keys, against the build's copy.
        built = os.path.join(os.path.dirname(os.path.abspath(listing)), "sealstone-extension", "manifest.json")
        try:
            with open(built, encoding="utf-8") as f:
                a = {k: v for k, v in json.load(f).items() if k not in STORE_ONLY_KEYS}
            with open(have["manifest.json"], encoding="utf-8") as f:
                b = {k: v for k, v in json.load(f).items() if k not in STORE_ONLY_KEYS}
            if a != b:
                bad.append("different manifest.json (beyond update_url and key)")
        except OSError:
            bad.append("manifest.json: build copy not found next to the listing")
    if bad:
        print("\n".join(bad))
        print(f"NOT the same as the build: {len(bad)} difference(s)")
        sys.exit(1)
    print(f"same as the build: {len(want)} files")


if __name__ == "__main__":
    main()
