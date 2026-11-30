# Hash libraries

Two scripts that asked whether Steam's own records could act as a second opinion on game files, and how noisy a watch on Steam updates and Workshop items would be. What they found shaped two features: Steam's answer under flagged files (see "A second opinion from Steam" in the README's False Positives section) and the Steam watch (README: Steam Watch).

Both only read Steam's files. Neither touches Ensign's database unless you point it there with `--ensign-db`, and then only to read. By default they print counts only, never paths, game names or item IDs.

| Script | What it does | Outcome |
|---|---|---|
| `steam_probe.py` | Reads the depot manifests in Steam's `depotcache`, checks whether they're on disk and readable, and compares a sample of their SHA-1s with the files | Manifests are there and match, so Steam's record can vouch for game files. Built as Steam evidence |
| `steam_changes_probe.py` | Compares each game's newest build with the one before, and counts Workshop items that carry programs, scripts or archives | Showed which signals are rare enough to watch. Built as the Steam watch |

An earlier probe for NIST's National Software Reference Library (NSRL) was removed: a match there means known software, not safe software, and the database is far too large for a desktop tool (see `docs/Large_Files_Research.md`).

## Running them

Standard library only. From the repo root:

```
python experiments/hash-libraries/steam_probe.py
python experiments/hash-libraries/steam_probe.py --ensign-db ~/.local/share/ensign-scan/system.db
python experiments/hash-libraries/steam_changes_probe.py
```

`--steam-root PATH` points them at a Steam folder other than the usual ones. `--show` lists what the counts are made of: paths, app IDs or item IDs. Keep that output to yourself.
