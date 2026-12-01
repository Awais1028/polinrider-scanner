# PolinRider Shield (polinrider-scanner)

[![CI](https://github.com/Awais1028/polinrider-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Awais1028/polinrider-scanner/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Blocks pushes and pull requests that carry the **PolinRider** malware kit, a loader campaign (publicly attributed to DPRK-linked actors) that has spread to more than a thousand GitHub repositories through hijacked developer accounts.

One Python file, standard library only, no install. It runs as a GitHub Action, a git pre-push hook or a plain command.

## Why scanning the latest commit isn't enough

PolinRider spreads from a developer's infected machine to every repo that developer can push to. It **force-pushes a forged copy of a real commit**, keeping the original message, author and date, and adds the malware to it. The commit looks normal in the history.

When a maintainer cleans up, the infected machine often force-pushes again, sometimes as a forged copy of the cleanup commit itself. An infection buried in history can also come back through a merge, a rebase or an old clone.

So this scanner checks **every commit a push or PR introduces**, not just the tip.

## What it detects

| Check | Catches |
|---|---|
| **VS Code auto-run** | `.vscode/tasks.json` tasks that run on folder open and call `node` on a non-JavaScript file; hidden tasks (`hide: true`, `reveal: never`); settings that turn on `task.allowAutomaticTasks` |
| **Payloads disguised as fonts** | Plain-text "fonts" (`.woff2`, `.ttf`, …) that are really scripts; scripts in `fonts/` folders with made-up extensions such as `fa-brand-400.orc` |
| **Padded config files** | `postcss` / `tailwind` / `vite` / `next` / `eslint` / `webpack` / … configs with code hidden after 120+ spaces (off-screen in editors and diffs), or lines over 500 bytes |
| **Env-var eval backdoor** | Source code that decodes an environment variable (`atob(process.env.…)`, `Buffer.from(process.env.…, 'base64')`) and runs code with `eval` / `new Function`; base64-encoded `files.catbox.moe` URLs planted in `.env` files |
| **Obfuscation** | Very long lines dense with `parseInt(0x…)` calls or `_0x…` identifiers |
| **Known files and markers** | Git blob IDs of payloads from real infections (caught even if renamed), plus the loader's marker strings and the wallet addresses and RPC hosts it uses (full list in `IOC_STRINGS` in `scan.py`) |

The heuristics don't depend on known file IDs, so new builds of the payload are still caught. Validated against real infected repositories, with no false positives on large clean codebases or on thousands of `node_modules` files.

## Use it

### GitHub Action

```yaml
# .github/workflows/malware-scan.yml
name: Malware scan
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0   # needed to scan every new commit
      - uses: Awais1028/polinrider-scanner@v1
```

Then, in **Settings → Rules**, make `scan` a required status check and **block force pushes** on your default branch. A forced push is how this malware gets in.

Prefer not to depend on an outside action? Copy `scan.py` to `.github/polinrider-scanner/scan.py` and run it directly:

```yaml
      - run: python3 -I .github/polinrider-scanner/scan.py --github-event "$GITHUB_EVENT_PATH"
      - run: python3 -I .github/polinrider-scanner/scan.py --current-tree
```

### Pre-push hook

```bash
cp hooks/pre-push .git/hooks/pre-push && chmod +x .git/hooks/pre-push
```

The hook looks for the scanner at `.github/polinrider-scanner/scan.py`; set `PRS_SCANNER` to use another path.

### Command line

Requires Python 3.10+ and git.

```bash
python3 scan.py --base origin/main --head HEAD   # commits a branch introduces
python3 scan.py --current-tree                   # files in the working copy
```

Exit code `0` means clean, `1` means blocked (each finding is printed as a GitHub `::error` annotation), and `2` means scanner error. An error is treated as a failure, so it never passes by default.

If some files legitimately contain indicator strings, such as an incident write-up, exclude them: `RMS_EXCLUDE="docs/incident.md" python3 scan.py --current-tree`. Markdown and text files are never checked for indicator strings.

## If it finds something

1. **Don't open the repo in VS Code and don't run `npm install`, `dev` or `build`** on an infected checkout. Opening the folder is enough to trigger the hidden task.
2. Check your repo's **Activity** tab (`/activity`). It shows which account really pushed each commit, even when the commit's author line is forged.
3. Treat that account's machine as compromised. Rotate its GitHub tokens and SSH keys, and remove its write access until the machine is cleaned.
4. Restore the affected files from the last clean commit, and block force pushes.
5. If an infected checkout was ever opened or built on your machine, rotate every credential that machine could reach: browser-saved passwords, crypto wallets, cloud keys and `.env` secrets.

Scanning blocks *new* infections. It doesn't undo code that already ran.

## In the wild

The scanner was used to build cleanup pull requests for infected public repositories:

- [devweekends/DW-Fellowship-DSA-Roadmap#53](https://github.com/devweekends/DW-Fellowship-DSA-Roadmap/pull/53)
- [avinyaweb/vitest-ctrf-json-reporter#9](https://github.com/avinyaweb/vitest-ctrf-json-reporter/pull/9)
- [DirectEd-Development/directed-smart-contract#4](https://github.com/DirectEd-Development/directed-smart-contract/pull/4)
- [CollActionteam/collaction_cms#76](https://github.com/CollActionteam/collaction_cms/pull/76)
- [GDSC-COMSATS-Sahiwal/tegathon#36](https://github.com/GDSC-COMSATS-Sahiwal/tegathon/pull/36)
- [akashusr/rnext-batch-2-solutions#1](https://github.com/akashusr/rnext-batch-2-solutions/pull/1), [rnext-b3-assignments#1](https://github.com/akashusr/rnext-b3-assignments/pull/1), [rnext-batch-4-solutions#1](https://github.com/akashusr/rnext-batch-4-solutions/pull/1)

Campaign tracking and indicator lists: [OpenSourceMalware/PolinRider](https://github.com/OpenSourceMalware/PolinRider).

## Tests

```bash
python3 -m unittest discover tests
```

The test fixtures are synthetic look-alikes of the real payloads. They contain no working malicious code.

## Credits

This started as the malware scanner in [PAICE](https://paice.work) and is published with PAICE's permission. It has been extended to work in any repository and to catch newer variants of the kit.

## License

[MIT](LICENSE)
