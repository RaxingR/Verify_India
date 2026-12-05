#!/usr/bin/env python3
"""
RAXED ONTTO — JTR Hash Audit Helper
Author: Rajatava Ghosh (GitHub: Hypo46 / RaxingR)

Purpose
-------
A small, transparent CLI that wraps John the Ripper for AUTHORIZED password-
hash audits — e.g. your own NetworkWalks lab files (locked PDFs, practice
hash dumps) where you already know you're allowed to test the file.

It does three things, no magic, no obfuscation, no self-update, no network
calls to third-party "lookup" APIs:

  1. Identifies likely hash type(s) for a given hash string (pattern-based,
     offline — no data leaves your machine).
  2. Runs John the Ripper against a hash file you point it at, using a
     wordlist (default: rockyou.txt if present) and optional rule set.
  3. Writes a clean, timestamped report (txt) summarizing what was run and
     what was recovered, suitable for dropping into a lab write-up.

This script does NOT identify, look up, or de-anonymize any person. It only
operates on hash files you explicitly supply on your own machine/VM.

Usage
-----
    python3 raxed_jtr_audit.py identify "5f4dcc3b5aa765d61d8327deb882cf99"
    python3 raxed_jtr_audit.py crack hash1.txt --wordlist rockyou.txt
    python3 raxed_jtr_audit.py crack hash1.txt --format=Raw-MD5 --rules
    python3 raxed_jtr_audit.py show hash1.txt
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime

# ---------------------------------------------------------------------------
# Branding / banner
# ---------------------------------------------------------------------------

RESET = "\033[0m"
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
WHITE = "\033[97m"
BOLD = "\033[1m"
DIM = "\033[2m"

TOOL_NAME = "RAXED ONTTO"
AUTHOR = "Rajatava Ghosh"
REPORT_DIR = "Raxed JTR Reports"


def banner():
    print(f"{CYAN}{BOLD}")
    print("╔══════════════════════════════════════════════════════════════╗")
    print(f"║{YELLOW}{BOLD}              {TOOL_NAME} — JTR AUDIT HELPER              {CYAN}{BOLD}║")
    print("║                                                              ║")
    print(f"║{WHITE}        Hash Identification + John the Ripper Wrapper       {CYAN}{BOLD}║")
    print("╠══════════════════════════════════════════════════════════════╣")
    print(f"║{CYAN}  Author     {WHITE}: {AUTHOR:<50}{CYAN}║")
    print(f"║{CYAN}  Scope      {WHITE}: Your own hashes / your own lab files only  {CYAN}║")
    print(f"║{CYAN}  Requires   {WHITE}: John the Ripper (john) on PATH              {CYAN}║")
    print("╚══════════════════════════════════════════════════════════════╝")
    print(f"{RESET}")


# ---------------------------------------------------------------------------
# Hash identification (offline, pattern-based — no network, no third party)
# ---------------------------------------------------------------------------

HASH_PATTERNS = [
    # (regex, label, likely john --format value)
    (r"^[a-fA-F0-9]{32}$", "MD5 / NTLM (32 hex chars)", "Raw-MD5 or NT"),
    (r"^[a-fA-F0-9]{40}$", "SHA-1 (40 hex chars)", "Raw-SHA1"),
    (r"^[a-fA-F0-9]{56}$", "SHA-224 (56 hex chars)", "Raw-SHA224"),
    (r"^[a-fA-F0-9]{64}$", "SHA-256 (64 hex chars)", "Raw-SHA256"),
    (r"^[a-fA-F0-9]{96}$", "SHA-384 (96 hex chars)", "Raw-SHA384"),
    (r"^[a-fA-F0-9]{128}$", "SHA-512 (128 hex chars)", "Raw-SHA512"),
    (r"^\$1\$", "MD5 crypt (Unix)", "md5crypt"),
    (r"^\$2[aby]?\$", "bcrypt", "bcrypt"),
    (r"^\$5\$", "SHA-256 crypt (Unix)", "sha256crypt"),
    (r"^\$6\$", "SHA-512 crypt (Unix)", "sha512crypt"),
    (r"^\$y\$|^\$7\$", "yescrypt / scrypt (modern Linux /etc/shadow)", "crypt"),
    (r"^[A-Fa-f0-9]{32}:[A-Fa-f0-9]{32}$", "LM:NTLM pair", "LM or NT"),
    (r"^\$pdf\$", "PDF password hash (pdf2john output)", "PDF"),
    (r"^\$office\$", "MS Office password hash (office2john output)", "Office"),
    (r"^\$zip\$|^\$pkzip\$", "ZIP password hash (zip2john output)", "ZIP"),
    (r"^\$rar5?\$", "RAR password hash (rar2john output)", "rar / RAR5"),
]


def identify_hash(value: str):
    value = value.strip()
    matches = []
    for pattern, label, fmt in HASH_PATTERNS:
        if re.search(pattern, value):
            matches.append((label, fmt))
    return matches


def cmd_identify(args):
    banner()
    matches = identify_hash(args.hash)
    print(f"{WHITE}Input:{RESET} {args.hash}\n")
    if not matches:
        print(f"{RED}No known pattern matched.{RESET}")
        print(f"{DIM}Tip: if this came from pdf2john / office2john / zip2john / rar2john,")
        print(f"the $prefix$ at the start of the line usually tells John the format directly.{RESET}")
        return
    print(f"{GREEN}Possible match(es):{RESET}")
    for label, fmt in matches:
        print(f"  {CYAN}-{RESET} {label}   {DIM}(try: --format={fmt}){RESET}")
    print(f"\n{YELLOW}Note:{RESET} pattern matching can be ambiguous (e.g. 32 hex chars could be")
    print("MD5 or NTLM). When unsure, just omit --format and let John auto-detect,")
    print("or run `john --list=formats` to see exact names on your system.")


# ---------------------------------------------------------------------------
# John the Ripper wrapper
# ---------------------------------------------------------------------------

def find_john():
    return shutil.which("john")


def find_default_wordlist():
    candidates = [
        "/usr/share/wordlists/rockyou.txt",
        "/usr/share/wordlists/rockyou.txt.gz",
        os.path.join(os.getcwd(), "rockyou.txt"),
    ]
    for c in candidates:
        if os.path.exists(c):
            return c
    return None


def cmd_show(args):
    banner()
    john = find_john()
    if not john:
        print(f"{RED}John the Ripper not found on PATH.{RESET}")
        return
    if not os.path.exists(args.hashfile):
        print(f"{RED}Hash file not found: {args.hashfile}{RESET}")
        return
    print(f"{CYAN}Cracked credentials currently known for {args.hashfile}:{RESET}\n")
    subprocess.run([john, "--show", args.hashfile])


def cmd_crack(args):
    banner()

    john = find_john()
    if not john:
        print(f"{RED}John the Ripper ('john') not found on PATH.{RESET}")
        print(f"{DIM}Install it first (Kali: already present; else `apt install john`).{RESET}")
        sys.exit(1)

    if not os.path.exists(args.hashfile):
        print(f"{RED}Hash file not found: {args.hashfile}{RESET}")
        sys.exit(1)

    wordlist = args.wordlist or find_default_wordlist()
    if not wordlist:
        print(f"{RED}No wordlist found or specified.{RESET}")
        print(f"{DIM}Pass one explicitly with --wordlist /path/to/list.txt{RESET}")
        sys.exit(1)
    if not os.path.exists(wordlist):
        print(f"{RED}Wordlist not found: {wordlist}{RESET}")
        sys.exit(1)

    cmd = [john]
    if args.format:
        cmd.append(f"--format={args.format}")
    cmd.append(f"--wordlist={wordlist}")
    if args.rules:
        cmd.append("--rules")
    cmd.append(args.hashfile)

    print(f"{WHITE}Target hash file:{RESET} {args.hashfile}")
    print(f"{WHITE}Wordlist:{RESET}        {wordlist}")
    if args.format:
        print(f"{WHITE}Format:{RESET}          {args.format}")
    print(f"{WHITE}Rules:{RESET}           {'on' if args.rules else 'off'}")
    print(f"\n{YELLOW}Running:{RESET} {' '.join(cmd)}\n")
    print(f"{CYAN}{'='*66}{RESET}")

    start = datetime.now()
    result = subprocess.run(cmd, capture_output=True, text=True)
    end = datetime.now()

    print(result.stdout)
    if result.stderr:
        print(f"{DIM}{result.stderr}{RESET}")

    print(f"{CYAN}{'='*66}{RESET}")

    # Pull cracked results via --show
    show_cmd = [john, "--show"]
    if args.format:
        show_cmd.append(f"--format={args.format}")
    show_cmd.append(args.hashfile)
    show_result = subprocess.run(show_cmd, capture_output=True, text=True)

    print(f"\n{GREEN}Recovered (via john --show):{RESET}")
    print(show_result.stdout or "(none yet — may still be cracking, or no match in this wordlist)")

    if args.save:
        save_report(args, cmd, result, show_result, start, end)


def save_report(args, cmd, run_result, show_result, start, end):
    if not os.path.exists(REPORT_DIR):
        os.makedirs(REPORT_DIR)
    stamp = start.strftime("%Y%m%d_%H%M%S")
    path = os.path.join(REPORT_DIR, f"jtr_report_{stamp}.txt")
    with open(path, "w", encoding="utf-8") as f:
        f.write(f"{TOOL_NAME} — JTR Audit Report\n")
        f.write(f"Author: {AUTHOR}\n")
        f.write("=" * 60 + "\n")
        f.write(f"Started:  {start.isoformat()}\n")
        f.write(f"Finished: {end.isoformat()}\n")
        f.write(f"Hash file: {args.hashfile}\n")
        f.write(f"Command:   {' '.join(cmd)}\n")
        f.write("=" * 60 + "\n\n")
        f.write("--- john stdout ---\n")
        f.write(run_result.stdout or "(empty)\n")
        f.write("\n--- john --show (recovered credentials) ---\n")
        f.write(show_result.stdout or "(none)\n")
    print(f"\n{GREEN}Report saved:{RESET} {path}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def build_parser():
    p = argparse.ArgumentParser(
        prog="raxed_jtr_audit.py",
        description=f"{TOOL_NAME} — JTR hash identification + audit wrapper (by {AUTHOR})",
    )
    sub = p.add_subparsers(dest="command", required=True)

    p_id = sub.add_parser("identify", help="Identify likely hash type from a hash string")
    p_id.add_argument("hash", help="The hash string to identify")
    p_id.set_defaults(func=cmd_identify)

    p_crack = sub.add_parser("crack", help="Run John the Ripper against a hash file")
    p_crack.add_argument("hashfile", help="Path to the hash file (e.g. pdf2john output)")
    p_crack.add_argument("--wordlist", help="Path to wordlist (default: rockyou.txt if found)")
    p_crack.add_argument("--format", help="John --format value, e.g. Raw-MD5, PDF, Office")
    p_crack.add_argument("--rules", action="store_true", help="Enable John's mangling rules")
    p_crack.add_argument("--save", action="store_true", help="Save a timestamped text report")
    p_crack.set_defaults(func=cmd_crack)

    p_show = sub.add_parser("show", help="Show already-cracked credentials for a hash file")
    p_show.add_argument("hashfile", help="Path to the hash file")
    p_show.set_defaults(func=cmd_show)

    return p


def main():
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
