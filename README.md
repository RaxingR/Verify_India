# RAXED ONTTO — JTR Hash Audit Helper

**Author:** Rajatava Ghosh ([@Hypo46](https://github.com/Hypo46) / [@RaxingR](https://github.com/RaxingR))
**Program:** NetworkWalks Cybersecurity Program, Batch B084J

A small, transparent command-line tool that wraps [John the Ripper](https://www.openwall.com/john/) for **authorized** password-hash audits — built as a follow-up to the Week 3 JTR / Johnny GUI lab, so repeated hash-cracking steps don't have to be typed out by hand every time.

> ⚠️ **Scope:** This tool only operates on hash files you explicitly provide on your own machine or VM (e.g. your own locked lab PDFs, practice hash dumps). It does not look up, identify, or de-anonymize people, and it makes no network calls to any third-party "lookup" service. It is a local wrapper around John the Ripper, nothing more.

---

## What it does

| Command | Purpose |
|---|---|
| `identify` | Offline, pattern-based guess of a hash's type (MD5, SHA-family, NTLM, bcrypt, Unix crypt variants, `pdf2john` / `office2john` / `zip2john` / `rar2john` output) |
| `crack` | Runs John the Ripper against a hash file with a wordlist, optional mangling rules, and an optional saved report |
| `show` | Prints whatever John has already cracked for a given hash file |

No obfuscation, no self-update / auto-download step, no hidden network calls — the whole script is plain, readable Python so it's easy to review before running.

---

## Requirements

- Python 3.8+
- [John the Ripper](https://www.openwall.com/john/) (`john`) available on your `PATH`
  - Pre-installed on Kali Linux
  - Elsewhere: `sudo apt install john`
- A wordlist (e.g. `rockyou.txt`, commonly at `/usr/share/wordlists/rockyou.txt` on Kali)

---

## Installation

```bash
git clone https://github.com/Hypo46/<this-repo>.git
cd <this-repo>
python3 raxed_jtr_audit.py --help
```

No extra pip dependencies — it only uses the Python standard library plus your system's `john` binary.

---

## Usage

### 1. Identify a hash

```bash
python3 raxed_jtr_audit.py identify "5f4dcc3b5aa765d61d8327deb882cf99"
```

Suggests the likely hash family and the `--format` value to pass to John.

### 2. Crack a hash file

```bash
python3 raxed_jtr_audit.py crack hash1.txt --wordlist rockyou.txt
```

Optional flags:

```bash
--format=PDF        # force a specific John format (e.g. PDF, Office, Raw-MD5, NT)
--rules             # enable John's word-mangling rules
--save              # write a timestamped .txt report to "Raxed JTR Reports/"
```

Example, matching the Week 3 JTR/Johnny lab (`My Locked PDF1.pdf`):

```bash
pdf2john "My Locked PDF1.pdf" > hash1.txt
python3 raxed_jtr_audit.py crack hash1.txt --format=PDF --save
```

### 3. Show already-cracked credentials

```bash
python3 raxed_jtr_audit.py show hash1.txt
```

---

## Sample report output

When run with `--save`, a report like this is written to `Raxed JTR Reports/jtr_report_<timestamp>.txt`:

```
RAXED ONTTO — JTR Audit Report
Author: Rajatava Ghosh
============================================================
Started:  2026-12-06T10:15:00
Finished: 2026-12-06T10:15:42
Hash file: hash1.txt
Command:   john --format=PDF --wordlist=rockyou.txt hash1.txt
============================================================

--- john stdout ---
...

--- john --show (recovered credentials) ---
hash1.txt:examplepass123
```

Handy for dropping straight into a lab write-up or GitHub README of its own.

---

## Legal / ethical note

Password auditing tools like John the Ripper are legitimate and widely used for authorized security testing — but only on systems, files, and accounts you own or are explicitly authorized to test. Running this against anyone else's data without permission may violate the IT Act 2000, the DPDP Act 2023, and other applicable law. Use it only on your own lab files.

---

## Related labs

- [NETWORKWALKS-B084J-WK3-JTR-PASSWORD-AUDIT](https://github.com/Hypo46/NETWORKWALKS-B084J-WK3-JTR-PASSWORD-AUDIT) — JTR CLI + Johnny GUI, Week 3 Module 1
- [NETWORKWALKS-B084J-WK3-PASSWORD-CRACKING-NW-TOOLS](https://github.com/Hypo46/NETWORKWALKS-B084J-WK3-PASSWORD-CRACKING-NW-TOOLS) — NetworkWalks browser-based tools, Week 3 Module 2
- [NETWORKWALKS-B084J-WK3-HexStrike-MCP-Claude-Lab](https://github.com/Hypo46/NETWORKWALKS-B084J-WK3-HexStrike-MCP-Claude-Lab) — AI-assisted JTR cracking via HexStrike MCP + Claude Desktop

---

## License

MIT (or update to your preferred license before publishing).
