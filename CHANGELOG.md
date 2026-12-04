# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic
Versioning](https://semver.org/spec/v2.0.0.html).

<!-- textlint-disable -->

## [Unreleased]

### TBA

---

## [0.2.0] — 2026-11-25

### Added
- **Explorer UI** — full hunting interface: filter-by-rule, filter-by-tag, detection-tier buttons, text query field with autocomplete and syntax highlighting
- Table mode pagination with configurable page size (50 / 100 / 250 / 500 rows)
- Version badge overlaid on graph canvas (bottom-right, semi-transparent)
- `scan_text` expansion in-place per row; direct VirusTotal links per sample
- Tag coloring by threat category

### Changed
- Version tracking promoted to first-class artifact: `__version__` in `cairn/__init__.py` is the single source of truth

---

## [0.1.0] — 2026-09-30

### Added
- **Acquisition engine**: `cairn pull` / `pull-enabled` — filter-based bulk acquisition from VirusTotal
- `cairn refresh` — single-sample metadata update; `--behaviours` flag for sandbox ETW data
- `cairn pivot` — relationship traversal (similar files, dropped files, communicating files, embedded URLs)
- 32 acquisition filters across 25 enabled channels covering AI API endpoints, MCP tool schemas, local inference runtimes, agentic tooling, and behavioral network patterns
- `behavior-ai-provider` filter — `behaviour_network:` modifier finds packed/obfuscated samples invisible to `content:` filters
- `spectral-hunt` filter — exploits a URL construction bug in SPECTRAL as a unique acquisition anchor
- `mcp-implant-hunt` filter — `content:"mcp"` + tool-schema strings; 80% rule-hit rate
- **Detection**: custom YARA engine (no `yara-python` dependency); runs on VT metadata text, not binary content
- 65 rules across three tiers: T1 (structural/generic), T2 (behavioral co-occurrence), T3 (family-specific)
- `cairn rescan` — re-runs all rules against corpus with zero API calls after rule changes
- `cairn validate-seeds` — confirms known-family seeds still fire expected rules
- `cairn validate-rules` — syntax check and tier-count verification
- **Corpus**: SQLite corpus (`data/cairn.sqlite`) — 10 tables
- `cairn seed-add` / `cairn seeds` — known-family seed management
- `cairn retrohunt` — submits YARA rules to VirusTotal retrohunt jobs
- `/talos-publish` skill — preflight checklist + guided copy from `docs/families/` to TALOS-CAIRN

<!-- textlint-enable -->
