#!/usr/bin/env python3
"""Paginate aire decrypt_strings and surface English-like hits.

Usage: scripts/decrypt_hunt.py <binary> [--min N] [--max-pages N]
Ranks by vowel+space density (real text) over garbage decryptions.
"""
import json, subprocess, sys

AIRE = "./zig-out/bin/aire"
BIN = sys.argv[1]
MINL = 8
MAXP = 40
args = sys.argv[2:]
if "--min" in args:
    MINL = int(args[args.index("--min") + 1])
if "--max-pages" in args:
    MAXP = int(args[args.index("--max-pages") + 1])

VOWELS = set("aeiouAEIOU ")
def score(text):
    if not text:
        return 0.0
    v = sum(1 for c in text if c in VOWELS)
    letters = sum(1 for c in text if c.isalpha())
    return (v + letters) / len(text)

hits = []
page = 0
off = 0
extra = []
if "--section" in args:
    extra = ["--section", args[args.index("--section") + 1]]
while page < MAXP:
    out = subprocess.run(
        [AIRE, BIN, "decrypt_strings", "--json", "--min", str(MINL),
         "--limit", "1000", "--offset", str(off)] + extra,
        capture_output=True, text=True)
    if out.returncode != 0:
        print("aire failed:", out.stderr[:200])
        break
    d = json.loads(out.stdout)
    items = d["items"]
    hits.extend(items)
    page += 1
    off += len(items)
    if len(items) < 1000:
        break

print(f"total hits scanned: {len(hits)} (pages {page})")
ranked = sorted(hits, key=lambda h: score(h["text"]), reverse=True)
shown = 0
for h in ranked:
    t = h["text"]
    if len(t) < MINL:
        continue
    s = score(t)
    if s < 0.62:
        break
    print(f'{s:.2f} {h["addr"]} key={h["key"]} {h["cipher"]} {t[:90]!r}')
    shown += 1
    if shown >= 60:
        break
print(f"shown {shown}")
