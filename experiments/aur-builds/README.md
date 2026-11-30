# AUR builds

One script that asked whether a simple rule could have caught AUR packages taken over by attackers: a build script that suddenly fetches more code, committed by an author the package never had before.

| Script | What it does | Outcome |
|---|---|---|
| `aur_history_probe.py` | Walks the git history your AUR helper keeps of every package it built, and counts how often "new author" and "new network fetch" fire, alone and together | Not built for the AUR. The idea of watching what changes between builds went to Steam instead, as the Steam watch |

It only reads the clones your AUR helper already keeps (`~/.cache/yay/<pkg>`, `~/.cache/paru/clone/<pkg>`) and prints counts. Standard library and `git` only:

```
python experiments/aur-builds/aur_history_probe.py
```

`--cache PATH` adds another clone folder. `--show` prints package names and the matching lines; keep that output to yourself. The script's own header lists the rule's limits, such as author emails being whatever the committer's git said.
