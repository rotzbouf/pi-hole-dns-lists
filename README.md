# pi-hole-dns-lists

DNS blocklists for use with [Pi-Hole](https://pi-hole.net/).

Sources are organized into categories. Each category has a `.list` file (source URLs)
and a generated `.txt` file (compiled, deduplicated domains) ready to use in Pi-Hole.

## Setup

1. Login to your Pi-Hole
2. Go to **Settings → Blocklists**
3. Add the raw URL(s) of the categories you want
4. Run **Update Gravity**

You may remove all default Pi-Hole blocklists — they are already included here.

---

## Lists

### threat.txt — Malware, phishing, C2, ransomware, scam, fraud
```
https://raw.githubusercontent.com/rotzbouf/pi-hole-dns-lists/master/threat.txt
```

### ads.txt — Advertising domains
```
https://raw.githubusercontent.com/rotzbouf/pi-hole-dns-lists/master/ads.txt
```

### tracking.txt — Trackers and privacy
```
https://raw.githubusercontent.com/rotzbouf/pi-hole-dns-lists/master/tracking.txt
```

### telemetry.txt — Native device and OS telemetry
```
https://raw.githubusercontent.com/rotzbouf/pi-hole-dns-lists/master/telemetry.txt
```

### gambling.txt — Gambling, fakenews, cryptomining
```
https://raw.githubusercontent.com/rotzbouf/pi-hole-dns-lists/master/gambling.txt
```

---

## Keeping the lists up to date

The `.txt` files are rebuilt automatically every day by the
[Update lists](.github/workflows/update-lists.yml) GitHub Action and committed to `master`
when something changed. If a list would shrink by more than 30 % (e.g. a large source is
temporarily down), the run aborts without committing and simply tries again the next day.
You can also start it manually under **Actions → Update lists → Run workflow**.

New sources are added automatically every Monday by the
[Discover sources](.github/workflows/discover-sources.yml) workflow. It looks at vetted
catalogs only ([firebog.net](https://firebog.net/) lists marked ✓ and the HaGeZi `native.*`
telemetry lists) and adds a source to its `.list` file when it brings at least 100 new
domains, keeps the category's `.txt` under 80 MB, and is not listed in
[`sources-ignore.list`](sources-ignore.list). At most 5 sources are added per run; the
commit message lists what was added and why others were skipped. To get rid of a source
for good, remove it from its `.list` file and add the URL to `sources-ignore.list`.

To work on the sources locally, use `update.sh`. It checks source URL health, removes
defunct entries, adds curated sources, and rebuilds the compiled `.txt` files.

```bash
# Check which source URLs are still alive
./update.sh

# Remove dead URLs + rebuild .txt files
./update.sh --update --generate

# Preview changes without modifying any files
./update.sh --update --dry-run

# Add a specific URL to a category
./update.sh --add https://example.com/blocklist.txt --to threat
./update.sh --add https://example.com/blocklist.txt --to ads

# Auto-add all live curated sources not yet in any list
./update.sh --recommend

# Preview what --recommend would add
./update.sh --recommend --dry-run
```

Available categories for `--to`: `threat`, `ads`, `tracking`, `telemetry`, `gambling`

---

## Whitelists & further resources

- [Commonly whitelisted domains](https://discourse.pi-hole.net/t/commonly-whitelisted-domains/212)
- [firebog.net](https://firebog.net/) — curated, regularly tested blocklist collection
- [hagezi/dns-blocklists](https://github.com/hagezi/dns-blocklists) — comprehensive, actively maintained lists
