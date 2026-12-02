# ClamAV diagnostics

Asked: when clamd or clamscan answers "OK", what did it actually look at? Which of ClamAV's limits, caps and format gaps end a scan early and still answer "OK"?

Every test plants its own signature, writes down its prediction before it runs, and records what ClamAV answered. The results and what they mean are written up in [`docs/ClamAV_Engine_Diagnostics.md`](../../docs/ClamAV_Engine_Diagnostics.md).

| Kit | What it is |
|---|---|
| `clamav-diag-kit-2026-12-02.tar.gz` | The first kit, as run on Ubuntu 24.04 with ClamAV 1.5.5 built from source into `/opt/clamav155` |
| `clamav-diag-kit-2026-12-02-arch.tar.gz` | The kit as run on Arch with packaged ClamAV 1.5.4: paths set to `/usr/bin`, and the fixes that run needed (a self-sizing cache test that freezes clamd, sudo's `use_pty`, `arj` optional). Use this one |

To run the Arch kit:

```
tar xzf clamav-diag-kit-2026-12-02-arch.tar.gz
cd clamav-diag
./run_all.sh
```

`run_all.sh` lists what it needs: ClamAV, a `clamav` user, sudo (each clamd test starts its own clamd, on its own socket, and stops it afterwards), Python with `pefile`, and a few archive tools. It writes samples next to itself, including sparse files over 2 GiB, so run it from a folder on disk rather than a RAM-backed `/tmp`. `summarize.py` prints every falsified or inconclusive prediction.
