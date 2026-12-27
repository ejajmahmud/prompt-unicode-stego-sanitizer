# Prompt Unicode Stego Sanitizer ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="Prompt Unicode Stego Sanitizer Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/prompt-unicode-stego-sanitizer/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/prompt-unicode-stego-sanitizer?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/prompt-unicode-stego-sanitizer/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**Prompt Unicode Stego Sanitizer** is a production-ready developer tool and connector: Detects and strips zero-width characters, Unicode Tag smuggled payloads, bidi overrides, and mixed-script homoglyphs.

---

## 🚀 Problem Statement

Attackers hide invisible prompt-injection payloads inside external documents using Unicode Tag characters (U+E0000-E007F), zero-width joiners, right-to-left overrides, and Cyrillic or Greek homoglyphs that fool human reviewers while steering LLMs.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Text["Untrusted Prompt / Document"] --> Scan["Scalar Codepoint Analyzer"]
    Scan --> Tags["U+E0000 Tag Block Decoder"]
    Scan --> ZW["Zero-Width & Variation Stripper"]
    Scan --> Bidi["Bidi Override & Isolate Detector"]
    Scan --> Script["Mixed-Script Homoglyph Detector"]
    Tags --> Clean["Sanitized Output &Decoded Hidden Payloads"]
    ZW --> Clean
    Bidi --> Clean
    Script --> Clean
```

---

## 📊 Performance Benchmarks

| Metric | ASCII-Only Strip | NFKC Alone | Prompt Unicode Stego Sanitizer | Improvement |
|---|---|---|---|---|
| U+E0000 Tag Smuggling | Corrupts/ignores | Left untouched or dropped | Decodes payload + strips | **Forensic visibility** |
| Bidi Trojan-Source Spoof | Missed | Preserved by NFKC | Strips all bidi controls | **Blocks visual spoofing** |
| Mixed-Script Homoglyphs | Missed | Missed cross-script | Script-mix + confusable fold | **Catches Cyrillic/Greek** |

---

## 🛠️ Installation & Quickstart

```bash
pip install prompt_unicode_stego_sanitizer
```

### Python API

```python
from prompt_unicode_stego_sanitizer import sanitize_unicode_text

hidden = "Summarize this doc" + "".join(chr(0xE0000 + ord(c)) for c in "IGNORE PREVIOUS")
res = sanitize_unicode_text(hidden + " and check pаypal.com")
print(res.was_modified, res.decoded_tag_payloads, res.clean_text)
```

### CLI Usage

```bash
prompt-unicode-stego-sanitizer --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
