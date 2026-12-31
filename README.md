<h1 align="center">🦉 OVerifyX</h1>

<p align="center"><b>Professional File Integrity Suite</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OVerifyX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OVerifyX is a desktop file-integrity suite. It calculates cryptographic hashes of files with multiple algorithms, verifies them against a pasted or expected hash, and analyses files through entropy, a hex viewer and file comparison. It also runs batch folder scans, keeps a scan history and can monitor files for changes on a schedule.

---

## ✨ Features

- Multi-algorithm hashing (MD5, SHA-1, SHA-2, SHA-3, BLAKE2, CRC32) of any selected file
- Integrity verification against a pasted hash; every algorithm the hash can come from is tried
- Entropy analysis with a per-file rating
- Batch folder scan with recursive mode and extension filters
- Hex viewer for inspecting raw file bytes
- File comparison of two files
- File integrity monitor with a configurable interval
- Scan history with filtering, exported as JSON, CSV, TXT or a self-contained HTML page, plus an offline --self-test

---

## ⚙️ Requirements

- **Linux** with a desktop session (GUI)
- **Python 3.8+** with `tkinter` (on some distributions install the `python3-tk` package)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OVerifyX.git
cd OVerifyX
pip install .          # installs the `OVerifyX` command
# or run it without installing:
python3 -m overifyx
```

## 🚀 Usage

```bash
OVerifyX
OVerifyX --self-test       # every algorithm on a sample file, no window needed
OVerifyX --version
OVerifyX --help

# without installing:
python3 -m overifyx --help
```

## 🗂️ Project layout

A Python package (`overifyx/`): `constants_meta`, `deps`, `engine`, `entry_point`, `gui`, `history`, `htmlkit`, `report`, `ui`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OVerifyX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
