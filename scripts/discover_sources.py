#!/usr/bin/env python3
"""Find new blocklist sources in vetted catalogs and add the good ones to the .list files.

Catalogs:
  - Firebog (https://v.firebog.net/hosts/csv.txt): only lists marked "tick"
    (vetted, few false positives).
  - HaGeZi native.* telemetry lists (from the dns-blocklists-legacy README).

For every candidate that is not in any .list file yet (and not in sources-ignore.list):
  1. download it and parse it the same way update.sh does,
  2. skip it if it yields no domains or fewer than MIN_NEW_DOMAINS domains that the
     category's .txt does not already contain,
  3. skip it if the category's .txt would grow past MAX_TXT_MB.
Accepted URLs (at most MAX_NEW_SOURCES per run) are appended to their
<category>.list. A Markdown report is written to the path given with --report;
the workflow commits the .list changes to master and the next daily
"Update lists" run rebuilds the .txt files.
"""

import argparse
import csv
import io
import os
import re
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CATEGORIES = ["threat", "ads", "tracking", "telemetry", "gambling"]
IGNORE_FILE = os.path.join(ROOT, "sources-ignore.list")

MIN_NEW_DOMAINS = int(os.environ.get("MIN_NEW_DOMAINS", "100"))
MAX_TXT_MB = float(os.environ.get("MAX_TXT_MB", "80"))  # margin below the 95 MB guard
MAX_NEW_SOURCES = int(os.environ.get("MAX_NEW_SOURCES", "5"))
TIMEOUT = 60
UA = "pi-hole-dns-lists source discovery"

FIREBOG_CSV = "https://v.firebog.net/hosts/csv.txt"
FIREBOG_CATEGORY = {
    "suspicious": "threat",
    "malicious": "threat",
    "advertising": "ads",
    "tracking": "tracking",
}
HAGEZI_README = "https://raw.githubusercontent.com/hagezi/dns-blocklists-legacy/main/README.md"

DOMAIN_RE = re.compile(
    r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$"
)
SKIP_HOSTS = {"localhost", "broadcasthost", "local", "ip6-localhost", "ip6-loopback", "loopback"}


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        return r.read().decode("utf-8", errors="replace")


def extract_domains(text):
    """Same rules as extract_domains() in update.sh (hosts or plain domain lists)."""
    out = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#!":
            continue
        parts = line.split()
        if parts[0] in ("0.0.0.0", "127.0.0.1", "::1"):
            if len(parts) < 2 or parts[1] in SKIP_HOSTS:
                continue
            d = parts[1]
        elif re.match(r"^[A-Za-z0-9]", parts[0]):
            d = parts[0]
        else:
            continue
        d = d.lower()
        if re.fullmatch(r"[0-9.]+", d) or not DOMAIN_RE.match(d):
            continue
        out.add(d)
    return out


def read_urls(path):
    try:
        with open(path) as f:
            return [l.strip() for l in f if l.strip() and not l.lstrip().startswith("#")]
    except FileNotFoundError:
        return []


def firebog_candidates():
    # Field order is not relied on: a row needs a category, the "tick" mark and a list URL.
    found = 0
    for row in csv.reader(io.StringIO(fetch(FIREBOG_CSV))):
        fields = [f.strip().lower() for f in row]
        if "tick" not in fields:
            continue
        cat = next((FIREBOG_CATEGORY[f] for f in fields if f in FIREBOG_CATEGORY), None)
        url = next((f.strip() for f in reversed(row) if f.strip().startswith("http")), None)
        if cat and url:
            found += 1
            yield cat, url, "Firebog ✓"
    if not found:
        raise RuntimeError("keine ✓-Listen erkannt, Format von csv.txt geändert?")


def hagezi_candidates():
    readme = fetch(HAGEZI_README)
    names = sorted(set(re.findall(r"/hosts/(native\.[a-z0-9.-]+)\.txt", readme)))
    for name in names:
        url = f"https://raw.githubusercontent.com/hagezi/dns-blocklists-legacy/main/hosts/{name}.txt"
        yield "telemetry", url, "HaGeZi"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", default="discovery-report.md")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    known = set(read_urls(IGNORE_FILE))
    for cat in CATEGORIES:
        known.update(read_urls(os.path.join(ROOT, f"{cat}.list")))

    candidates, errors = [], []
    for name, gen in (("Firebog", firebog_candidates), ("HaGeZi", hagezi_candidates)):
        try:
            candidates.extend([c for c in gen() if c[1] not in known])
        except Exception as e:  # catalog down: report and carry on with the other one
            errors.append(f"Katalog {name} nicht abrufbar: {e}")

    seen, accepted, rejected = set(), [], []
    txt_cache = {}
    for cat, url, origin in candidates:
        if url in seen:
            continue
        if len(accepted) >= MAX_NEW_SOURCES:
            rejected.append((cat, url, origin, f"Limit von {MAX_NEW_SOURCES} neuen Quellen pro Lauf erreicht, nächste Woche"))
            continue
        seen.add(url)
        try:
            new = extract_domains(fetch(url))
        except Exception as e:
            rejected.append((cat, url, origin, f"nicht abrufbar ({e})"))
            continue
        if not new:
            rejected.append((cat, url, origin, "keine lesbaren Domains (Format?)"))
            continue
        if cat not in txt_cache:
            path = os.path.join(ROOT, f"{cat}.txt")
            existing = set(open(path).read().split()) if os.path.exists(path) else set()
            size = os.path.getsize(path) if os.path.exists(path) else 0
            txt_cache[cat] = [existing, size]
        existing, size = txt_cache[cat]
        fresh = new - existing
        if len(fresh) < MIN_NEW_DOMAINS:
            rejected.append((cat, url, origin, f"nur {len(fresh)} neue Domains (von {len(new)})"))
            continue
        added_bytes = sum(len(d) + 1 for d in fresh)
        if (size + added_bytes) / 1024 / 1024 > MAX_TXT_MB:
            rejected.append((cat, url, origin,
                             f"{cat}.txt würde {(size + added_bytes) / 1048576:.0f} MB groß (Limit {MAX_TXT_MB:.0f} MB)"))
            continue
        existing |= fresh
        txt_cache[cat][1] = size + added_bytes
        accepted.append((cat, url, origin, len(new), len(fresh)))

    if not args.dry_run:
        for cat, url, *_ in accepted:
            with open(os.path.join(ROOT, f"{cat}.list"), "a") as f:
                f.write(url + "\n")

    lines = ["Automatisch aus geprüften Katalogen aufgenommen (Firebog ✓-Listen, HaGeZi).", ""]
    if accepted:
        lines += ["## Neue Quellen", "", "| Liste | Quelle | Katalog | Domains | davon neu |", "|---|---|---|---|---|"]
        lines += [f"| {c} | {u} | {o} | {n:,} | {f:,} |" for c, u, o, n, f in accepted]
        lines += ["", "Geschätzte Größe nach dem nächsten Neuaufbau:", ""]
        lines += [f"- {c}.txt: ~{s / 1048576:.0f} MB" for c, (_, s) in sorted(txt_cache.items())]
    else:
        lines += ["Keine neuen Quellen gefunden."]
    if rejected:
        lines += ["", "<details><summary>Übersprungen</summary>", "",
                  "| Liste | Quelle | Katalog | Grund |", "|---|---|---|---|"]
        lines += [f"| {c} | {u} | {o} | {r} |" for c, u, o, r in rejected]
        lines += ["", "</details>"]
    if errors:
        lines += ["", "**Hinweise:**", ""] + [f"- {e}" for e in errors]
    lines += ["", "Eine Quelle soll nie aufgenommen werden? URL aus der .list-Datei entfernen und in `sources-ignore.list` eintragen.",
              "Der nächste tägliche Lauf von „Update lists“ baut die .txt-Dateien neu."]
    with open(args.report, "w") as f:
        f.write("\n".join(lines) + "\n")

    print("\n".join(lines))
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as f:
            f.write(f"added={len(accepted)}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
