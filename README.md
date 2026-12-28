<div align="center">

  <img src="assets/kjagu_animated_shield.gif" alt="KJAGU shield" width="640" />

  <br/><br/>

  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-00FF73?style=flat-square&labelColor=060907" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux-00FF73?style=flat-square&labelColor=060907" alt="Platform: Windows and Linux" />
  <img src="https://img.shields.io/badge/python-3.10%2B-00FF73?style=flat-square&labelColor=060907" alt="Python 3.10+" />
  <img src="https://img.shields.io/badge/status-development%20prototype-FFC000?style=flat-square&labelColor=060907" alt="Status: development prototype" />

</div>

# KJAGU — Defensive Endpoint Threat Hunter

Kjagu is a **development-stage, defensive** endpoint auditing tool. It collects
local telemetry (processes, network connections, persistence locations, browser
extensions, loaded DLLs, and — on Windows — executable/writable memory regions),
scores it with local heuristics, and writes a JSON report. It is aimed at
spotting infostealer-like behaviour on a machine you own or administer.

It is **not** a production antivirus/EDR, and heuristic findings are leads to
investigate, not proof of infection. Expect false positives (game anti-cheat,
overlays, debuggers, and legitimate updaters can look suspicious to simple
rules).

**Safe by default:** scans are report-only (dry-run). Kjagu does not terminate
processes, suspend them, or quarantine files unless you explicitly pass
`--aggressive`. There is no cloud component and no API key is required for the
CLI scanner.

## Components and versions

The pieces version independently; there is no single "Kjagu 4.0" release yet.

| Component | Version in code | What it is |
|---|---|---|
| `kjagu_core.py` | 3.1 | Standalone CLI scanner + interactive shell (main entry point) |
| `extension/` + `bridge/` + `scanner/` | 4.0 prototype | Browser extension, native-messaging bridge, modular scanner |
| `kjagu_linux.py` | 1.0 | Read-only Linux rootkit-indicator checks |
| `kjagu_kmod.c` | — | Placeholder driver template (see below; do not build/load) |

## What actually works today

### Implemented

- **CLI scan** (`kjagu_core.py --scan` / `--quick`): process, network, registry
  Run/RunOnce, startup-folder, browser-extension, service, and loaded-DLL
  collection (fullest on Windows; reduced elsewhere), heuristic correlation
  with MITRE technique tags, and a JSON report.
- **Dry-run default** with `--aggressive`/`--kill` as the explicit opt-in for
  termination/quarantine, and `--dry-run` to force report-only.
- **Quarantine vault** with list/restore. Note: quarantined files are
  XOR-scrambled so they cannot run by accident — that is obfuscation, **not
  encryption**.
- **Static PE analysis** (`scanner/reverse_engineer.py`): hashes, entropy,
  import/string extraction, and a heuristic risk score. It never executes the
  analysed file.
- **Browser extension + native-messaging bridge** (prototype): popup/HUD,
  scan start, policy acceptance, and an approval queue — destructive actions
  from the bridge wait for explicit user approval.
- **Linux checks** (`kjagu_linux.py`): read-only indicators such as suspicious
  module names, `LD_PRELOAD`, kprobe entries, and `/proc` vs `ps` mismatches.
  These are noisy heuristics (process lists race), not verdicts.

### Experimental — read before use

- **Cookie vault** (`kjagu_core.py --vault`): encrypts Chromium/Firefox cookie
  databases with AES-256-GCM and then **deletes the originals**. The key is
  wrapped with a value derived from machine/user identifiers, which is
  obfuscation-grade binding, not a passphrase. There is currently **no
  built-in restore/decrypt command**. Back up your browser profile and test
  on a throwaway profile first. The bridge's `encrypt_cookies` command is
  deliberately disabled because its old implementation could not store its
  key and would have destroyed the originals.
- **"Kernel" scanning** (`scanner/kernel_access.py`) is user-mode heuristics
  (driver listing, module/DLL checks) gated behind policy acceptance and
  admin rights. It does not load a driver and cannot see true kernel hooks.
- **`kjagu_kmod.c` is a placeholder template** with stub functions. It is not
  a working or signed driver. Do not build or load it.

### Not implemented (despite older README claims)

- No real AI analysis: recommendations are local heuristic text. The
  extension injects a HUD into DeepSeek/Kimi chat pages but does not send
  evidence to those chats or read their replies.
- No AES-encrypted quarantine (see XOR note above), no signed releases, and
  no automatic remediation you should trust unattended.

## Quickstart

Requires Python 3.10+.

```bash
git clone https://github.com/demonala/Kjagu-Development-State.git
cd Kjagu-Development-State
pip install -r requirements.txt

python kjagu_core.py --help     # works even before dependencies are installed
python kjagu_core.py --quick    # report-only quick scan
python kjagu_core.py --scan     # report-only deep scan
python kjagu_core.py            # interactive shell (/scan, /quick, /status, /help)
```

Windows: `start.bat` does the dependency check and launches the CLI.
Linux/WSL: `./start.sh` (the full collector set is Windows-oriented; use
`python kjagu_linux.py` for the Linux indicator checks).

### CLI flags

| Flag | Effect |
|---|---|
| `--scan` | Deep scan, report-only unless `--aggressive` is also given |
| `--quick` | Processes/network/memory only |
| `--dry-run` | Force report-only (this is already the default) |
| `--aggressive`, `--kill` | Allow termination/quarantine of verified findings |
| `--vault` | Encrypt + delete browser cookie databases (experimental, see above) |
| `--quarantine-list` | List quarantined files |
| `--restore <ID>` | Restore a quarantined file |
| `--json <PATH>` | Write the JSON report to a custom path |

### Browser extension (prototype, Windows)

1. Install dependencies (above), then run `run_bridge.bat`. It registers the
   native-messaging host for Chrome/Brave/Edge/Chromium under your user
   account and prints the extension folder path for your machine.
2. Open `chrome://extensions` (or the Brave/Edge equivalent), enable
   **Developer mode**, choose **Load unpacked**, and select this repo's
   `extension/` folder.
3. The extension ID is deterministic because `extension/manifest.json`
   carries a public key; the bridge manifest's `allowed_origins` must match
   the ID your browser shows. If you regenerate the key, update
   `bridge/host_manifest.json` to match.

<div align="center">
  <img src="assets/kjagu_badge.gif" alt="KJAGU badge" width="160" />
</div>

## Repository layout

```
Kjagu-Development-State/
├── kjagu_core.py            # CLI scanner + interactive shell (v3.1)
├── kjagu_linux.py           # Linux read-only indicator checks (v1.0)
├── kjagu_kmod.c             # Placeholder driver template — do not load
├── start.bat / start.sh     # Launchers with dependency checks
├── run_bridge.bat           # Registers native host, prints extension steps
├── requirements.txt         # psutil, cryptography (+ pywin32/wmi on Windows)
├── assets/                  # Shield/badge artwork used above
├── extension/               # Manifest V3 extension (popup, HUD, background)
├── bridge/                  # Native-messaging host (Python + launcher + manifest)
└── scanner/                 # Modular scanner used by the bridge
    ├── kjagu_engine.py      # Orchestration + approval requests
    ├── recon_module.py      # Telemetry collection
    ├── reverse_engineer.py  # Static PE analysis
    ├── kernel_access.py     # User-mode driver/module heuristics (gated)
    ├── approval_system.py   # Approval queue for destructive actions
    ├── policy_manager.py    # Policy acceptance record
    └── report_generator.py  # JSON report writer
```

## Suggestions / roadmap

Concrete next steps, roughly in order of value:

1. **Keep dry-run the default everywhere** (done for the CLI) and add the same
   explicit opt-in language to the extension's destructive buttons.
2. **False-positive allowlist**: a user-editable allowlist (path/hash/signer)
   consulted before any finding is shown as a threat, seeded with the
   known-good patterns already in the verifier.
3. **Tests + CI**: unit tests for the quarantine round-trip, PE parser,
   bridge framing, and heuristic rules; CI already runs syntax/JSON checks
   on every push (`.github/workflows/ci.yml`) — extend it to run the tests.
4. **Cookie-vault restore path** before promoting `--vault`: a tested
   decrypt/restore command, a real user passphrase option, and never deleting
   originals until the vault copy verifies.
5. **Optional free-AI triage via OpenRouter**: instead of scraping web-chat
   pages, add an opt-in mode that sends a redacted evidence summary to a
   free model through one OpenRouter key (`openrouter/free` router,
   `OPENROUTER_API_KEY` from the environment, never committed). Keep local
   heuristics as the default and make the data-sharing explicit.
6. **Signed, versioned releases**: one version number across components,
   tagged releases with checksums, and eventually code-signing — security
   tools that ask for admin rights need provenance.
7. **Drop or finish the kernel story**: either remove `kjagu_kmod.c` or
   replace the placeholder with a properly reviewed, signed driver design.
   A stub driver in a security repo invites misuse and false confidence.

## Responsible use

Use Kjagu only on systems you own or are authorised to audit. Findings are
heuristics: verify before acting, especially before `--aggressive`, quarantine
restore, or anything involving drivers. If you find a real infection, isolate
the machine and follow proper incident-response process — this tool is a
triage aid, not a cleanup guarantee.

## Author

Developed by **demonala** // **Hendry** — Absolute Immortal Inc.

Licensed under the [MIT License](LICENSE).
