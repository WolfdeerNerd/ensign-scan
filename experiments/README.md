# Experiments

Scripts written to answer a question about Ensign before deciding whether to build something.

Nothing in this folder is part of Ensign:

- It isn't installed with the `ensign-scan` package.
- The test suite doesn't run it.
- It can change or be removed at any time.

Each subfolder is one line of investigation, with a README that says what was asked, how to run the scripts, and where the results are written up.

| Folder | Question | Write-up |
|---|---|---|
| [`large-files/`](large-files/) | How close to a real verdict can Ensign get on files over ClamAV's 2 GiB ceiling? | [`docs/Large_Files_Research.md`](../docs/Large_Files_Research.md) |
| [`hash-libraries/`](hash-libraries/) | Can Steam's own records vouch for game files, and which Steam changes are worth a look? | The README's False Positives and Steam Watch sections |
| [`aur-builds/`](aur-builds/) | Could "new author + new network fetch" have caught a hijacked AUR package? | [`aur-builds/README.md`](aur-builds/README.md) |
| [`weak-signatures/`](weak-signatures/) | What would keeping the signatures the sweep's YARA pass leaves out as "too weak" cost, and would they find anything? | The README's Large files section: since 0.16.0 they're searched in a YARA pass of their own |
| [`clamav-diagnostics/`](clamav-diagnostics/) | When ClamAV answers "OK", what did it actually look at? | [`docs/ClamAV_Engine_Diagnostics.md`](../docs/ClamAV_Engine_Diagnostics.md) |
