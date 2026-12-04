# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in
# all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
#
# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import os
import re
import socket
import sqlite3
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from cairn.config import PROJECT_ROOT, settings
from cairn.graph import build_graph


_CORPUS_PATH: Path | None = None
_RULES_PATH    = PROJECT_ROOT / "config" / "yara_rules.yar"
_FILTERS_PATH  = PROJECT_ROOT / "config" / "acquisition_filters.yaml"
_LOGO_PATH     = PROJECT_ROOT / "config" / "logo.png"
_FAVICON_PATH  = PROJECT_ROOT / "config" / "favicon.png"
_FAMILIES_DIR  = PROJECT_ROOT / "docs" / "families"
_ANALYSIS_DIR  = PROJECT_ROOT / "docs" / "analysis"
_CONFIRMED_DIR = PROJECT_ROOT / "docs" / "analysis" / "confirmed"
_RETRACTED_DIR = PROJECT_ROOT / "docs" / "retracted"


# ---------------------------------------------------------------------------
# Retracted family filter
# ---------------------------------------------------------------------------

def _retracted_families() -> set[str]:
    """Return set of family names that have been retracted and have no live published report."""
    retracted = set()
    if _RETRACTED_DIR.is_dir():
        for p in _RETRACTED_DIR.glob("*.md"):
            name = p.stem
            # A family with a retracted report AND a live published report (e.g. LLMGATE)
            # should still appear — only exclude if there's no live report anywhere
            if not (_FAMILIES_DIR / f"{name}.md").exists() and \
               not (_CONFIRMED_DIR / f"{name}.md").exists() and \
               not (_ANALYSIS_DIR / f"{name}.md").exists():
                retracted.add(name)
    return retracted


# ---------------------------------------------------------------------------
# Imphash framework classifier
# ---------------------------------------------------------------------------

# Static overrides for known imphashes where heuristics are ambiguous.
_IMPHASH_OVERRIDES: dict[str, tuple[str, str]] = {
    # (label, evidence)
    "5f7ebf9b9c24d6aab5a3ded5026639a1": ("Delphi (ASProtect)", "ASProtect-packed Delphi stub"),
}


def _classify_imphash(pe_info: dict[str, Any], tags: list[str]) -> tuple[str, str] | None:
    """Derive a framework label from PE import list and VT tags.

    Returns (label, evidence) or None if unclassifiable.
    """
    imphash = pe_info.get("imphash", "")
    if imphash in _IMPHASH_OVERRIDES:
        return _IMPHASH_OVERRIDES[imphash]

    import_list = pe_info.get("import_list") or []
    dlls = sorted({(e.get("library_name") or "").lower() for e in import_list} - {""})
    tag_set = {t.lower() for t in tags}

    # .NET — only imports mscoree.dll (CLR bootstrap stub)
    if dlls == ["mscoree.dll"]:
        return (".NET", "single mscoree.dll import")

    # Go — single kernel32.dll import, typically 64-bit with overlay
    if dlls == ["kernel32.dll"] and ("64bits" in tag_set or "overlay" in tag_set):
        return ("Go", "single kernel32.dll + 64-bit/overlay")

    # PyInstaller — imports python3x.dll
    py_dlls = [d for d in dlls if d.startswith("python3") and d.endswith(".dll")]
    if py_dlls:
        return ("PyInstaller", f"imports {py_dlls[0]}")

    # AutoIt — imports autoit or au3
    if any("autoit" in d or "au3" in d for d in dlls):
        return ("AutoIt", "AutoIt runtime DLL")

    # Electron / NSIS — characteristic DLL set for Chromium-based desktop apps
    if {"user32.dll", "comctl32.dll", "kernel32.dll", "advapi32.dll", "gdi32.dll"} <= set(dlls) and len(dlls) <= 6:
        return ("Electron/NSIS", "Chromium desktop installer DLL set")

    # VB6 — imports msvbvm60.dll (Visual Basic 6 runtime)
    if "msvbvm60.dll" in dlls:
        return ("VB6", "msvbvm60.dll runtime")

    # UCRT / modern MSVC — heavy api-ms-win-crt-* imports
    ucrt_count = sum(1 for d in dlls if d.startswith("api-ms-win-crt-"))
    if ucrt_count >= 3:
        return ("MSVC/UCRT", f"{ucrt_count} api-ms-win-crt-* imports")

    # NSIS installer — ole32+shell32+comctl32 with moderate DLL count
    if {"ole32.dll", "shell32.dll", "comctl32.dll"} <= set(dlls) and len(dlls) <= 8:
        return ("NSIS", "ole32+shell32+comctl32 installer DLL set")

    # UPX-packed — note the packer (often Go or Rust underneath)
    if "upx" in tag_set and len(dlls) <= 5:
        return ("UPX-packed", "UPX tag + minimal imports")

    # Rust — imports bcryptprimitives.dll with minimal other DLLs
    if "bcryptprimitives.dll" in dlls and len(dlls) <= 6:
        return ("Rust", "bcryptprimitives.dll + minimal imports")

    return None


# ---------------------------------------------------------------------------
# Graph builder (enriched with imphash + domain nodes)
# ---------------------------------------------------------------------------

def build_explorer_graph(corpus_path: Path) -> dict[str, list[dict[str, Any]]]:
    base = build_graph(database_path=corpus_path)
    nodes: dict[str, dict[str, Any]] = {n["id"]: n for n in base["nodes"]}
    edges: list[dict[str, Any]] = list(base["edges"])

    retracted = _retracted_families()

    # Canonical family aliases — variants documented under a single unified report.
    family_aliases: dict[str, str] = {
        "PROMPTSTEAL": "LAMEHUG",
    }

    # Derive family per sample from T3 rule name (parse FAMILY from T3-FAMILY_*)
    sample_families: dict[str, str] = {}
    for edge in edges:
        if edge["type"] == "matched_rule":
            rule = edge["target"]  # "rule:T3-TWINSPIN_..."
            rule_name = rule.removeprefix("rule:")
            if rule_name.startswith("T3-") and "_" in rule_name:
                family = rule_name[3:].split("_")[0]
                family = family_aliases.get(family, family)
                if family in retracted:
                    continue
                sha_node = edge["source"]
                sample_families.setdefault(sha_node, family)

    # Stamp family onto sample nodes
    for node_id, family in sample_families.items():
        if node_id in nodes:
            nodes[node_id]["family"] = family

    # Stamp cluster_id onto sample nodes from the latest cluster run
    with sqlite3.connect(corpus_path) as conn:
        conn.row_factory = sqlite3.Row
        run_row = conn.execute(
            "SELECT run_id FROM artifact_clusters ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        if run_row:
            for crow in conn.execute(
                "SELECT sha256, cluster_id FROM artifact_clusters WHERE run_id = ?",
                (run_row["run_id"],),
            ).fetchall():
                nid = f"sample:{crow['sha256']}"
                if nid in nodes:
                    nodes[nid]["cluster_id"] = crow["cluster_id"]

    # Enrich with imphash + domain nodes from raw_json
    with sqlite3.connect(corpus_path) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT sha256, raw_json FROM samples WHERE raw_json IS NOT NULL").fetchall()

    # Pre-compute how many corpus samples each submitter key appears on
    submitter_counts: dict[str, int] = {}
    for _row in rows:
        try:
            _raw = json.loads(_row["raw_json"])
        except (TypeError, ValueError):
            continue
        for _key in (_raw.get("cairn") or {}).get("submitter_keys") or []:
            submitter_counts[_key] = submitter_counts.get(_key, 0) + 1

    for row in rows:
        sha256 = row["sha256"]
        sample_id = f"sample:{sha256}"
        if sample_id not in nodes:
            continue
        try:
            raw = json.loads(row["raw_json"])
        except (TypeError, ValueError):
            continue

        attrs = raw.get("attributes") or {}
        rels = raw.get("relationships") or {}

        # Imphash node
        pe_info = attrs.get("pe_info") or {}
        imphash = pe_info.get("imphash")
        if imphash:
            ih_id = f"imphash:{imphash}"
            if ih_id not in nodes:
                fw = _classify_imphash(pe_info, attrs.get("tags") or [])
                if fw:
                    label = f"{fw[0]}  {imphash[:8]}"
                    nodes[ih_id] = {"id": ih_id, "label": label, "type": "imphash", "full": imphash, "framework": fw[0], "fw_evidence": fw[1]}
                else:
                    nodes[ih_id] = {"id": ih_id, "label": imphash[:12], "type": "imphash", "full": imphash}
            edges.append({"source": sample_id, "target": ih_id, "type": "shares_imphash", "weight": 1, "evidence": imphash})

        # Domain nodes from embedded_urls and contacted_domains
        domains: set[str] = set()
        for url_obj in (rels.get("embedded_urls") or {}).get("data", []):
            url_str = url_obj.get("id") or url_obj.get("url") or ""
            try:
                host = urlparse(url_str).hostname or ""
                if host and "." in host:
                    domains.add(host)
            except Exception:
                pass
        for dom_obj in (rels.get("contacted_domains") or {}).get("data", []):
            d = dom_obj.get("id") or dom_obj.get("name") or ""
            if d:
                domains.add(d)

        for domain in domains:
            dom_id = f"domain:{domain}"
            if dom_id not in nodes:
                nodes[dom_id] = {"id": dom_id, "label": domain, "type": "domain"}
            edges.append({"source": sample_id, "target": dom_id, "type": "communicates_with", "weight": 1, "evidence": domain})

        # Cert (rich_pe_header_hash) proxy node
        rich_hash = (attrs.get("pe_info") or {}).get("rich_pe_header_hash")
        if rich_hash:
            cert_id = f"cert:{rich_hash}"
            if cert_id not in nodes:
                nodes[cert_id] = {"id": cert_id, "label": rich_hash[:12], "type": "cert", "full": rich_hash}
            edges.append({"source": sample_id, "target": cert_id, "type": "shares_cert", "weight": 1, "evidence": rich_hash})

        # Submitter nodes from cairn.submitter_keys (populated by cairn fetch-submitters)
        cairn_meta = raw.get("cairn") or {}
        for key in (cairn_meta.get("submitter_keys") or []):
            sub_id = f"submitter:{key}"
            if sub_id not in nodes:
                nodes[sub_id] = {
                    "id": sub_id, "label": key, "type": "submitter", "full": key,
                    "corpus_sample_count": submitter_counts.get(key, 1),
                }
            edges.append({"source": sample_id, "target": sub_id, "type": "submitted_by", "weight": 1, "evidence": key})

    return {"nodes": list(nodes.values()), "edges": edges}


# ---------------------------------------------------------------------------
# YARA rule parser
# ---------------------------------------------------------------------------

def _parse_yara_rules(text: str) -> list[dict[str, Any]]:
    chunks = re.split(r'\n(?=rule\s)', text)
    rules = []
    for chunk in chunks:
        chunk = chunk.strip()
        if not chunk.startswith("rule "):
            continue
        name_m = re.match(r'rule\s+(\S+)', chunk)
        if not name_m:
            continue
        name = name_m.group(1)

        meta: dict[str, str] = {}
        meta_m = re.search(r'meta\s*:(.*?)(?:strings\s*:|condition\s*:)', chunk, re.DOTALL)
        if meta_m:
            for km in re.finditer(r'(\w+)\s*=\s*(?:"([^"]*)"|(\d+))', meta_m.group(1)):
                meta[km.group(1)] = km.group(2) if km.group(2) is not None else km.group(3)

        tier = meta.get("tier") or ("T3" if name.startswith("T3-") else "T2" if name.startswith("T2-") else "T1")
        rules.append({
            "name": name,
            "tier": tier,
            "description": meta.get("description", ""),
            "confidence": meta.get("confidence", ""),
            "artifact_class": meta.get("artifact_class", ""),
            "family": meta.get("family") or None,
        })
    return rules


# ---------------------------------------------------------------------------
# Archetype / family maps for analytics
# ---------------------------------------------------------------------------

ARCHETYPE_MAP: dict[str, list[str]] = {
    "A0":  ["ACELOADER", "VOZDYHAN", "XENORAT", "LUNAV2"],
    "A1":  ["PROMPTFLUX", "PROMPTLOCK", "HONESTCUE", "CSKETCH"],
    "A3":  ["FRUITSHELL", "PLOTSAFE", "HOLLOWCLAD", "MANTLEMAZE", "ROZESHELL", "GUARDBREAKER", "TEAMPCP"],
    "A4":  ["CLOSEDQUORUM", "WURM"],
    "A5":  ["TEAMPCP"],
    "A6":  ["PROMPTSTEAL", "QUIETVAULT", "KEYHARVEST", "ZER0TOOLS"],
    "A7":  ["PANDORA", "TWINSPIN", "WEIBOSPIN", "QUARK", "SPECTRAL", "NEPTUNE", "LAMEHUG", "WURM", "C2AGENT", "VOLTA", "ZFLAG", "NIKC2"],
    "A8":  ["QUIETVAULT"],
    "A9":  ["WURM"],
    "A10": ["LLMGATE"],
    "A11": ["OFRADR", "HCALLS", "VIBEINTERVIEW", "XEXAMAI"],
}

ARCHETYPE_NAMES: dict[str, str] = {
    "A0": "No AI Content",
    "A1": "LLM-Directed Payload Generation",
    "A3": "AI-Analysis Evasion",
    "A4": "LLM-Tasked C2",
    "A5": "LLM Infrastructure Supply Chain Attack",
    "A6": "AI Credential Harvester",
    "A7": "LLM-Augmented Offensive Tool",
    "A8": "Malicious AI SDK / Package",
    "A9": "LLM-Assisted Worm",
    "A10": "AI-Domain Decoy Traffic",
    "A11": "Agentic AI Abuse Tool",
}

# Approximate T2 rule → archetype signal mapping
_T2_ARCHETYPE_SIGNAL: dict[str, list[str]] = {
    "T2-Multi_Model_Provider_Cooccurrence": ["A7"],
    "T2-AI_Decoy_Prompt_In_Malware": ["A3"],
    "T2-Telegram_LLM_C2": ["A4", "A7"],
    "T2-Local_Inference_Deploy": ["A7"],
    "T2-Local_Inference_Persistence": ["A7"],
    "T2-MCP_Client_Endpoint_PE": ["A7"],
}

GRAY_FAMILIES: set[str] = {"TWINSPIN", "WEIBOSPIN", "QUARK", "NEPTUNE", "OFRADR", "HCALLS", "VIBEINTERVIEW", "XEXAMAI", "ZFLAG"}

ARCHETYPE_COLORS: dict[str, str] = {
    "A0": "#5a6070", "A1": "#38bdf8", "A3": "#ef5a5a", "A4": "#c084fc",
    "A5": "#f59e0b", "A6": "#22d3ee", "A7": "#4fef8e", "A8": "#f472b6",
    "A9": "#fb923c", "A10": "#a78bfa", "A11": "#facc15",
}

# A7 sophistication ladder levels
_A7_LEVELS = [
    {"level": 1, "label": "Single Provider", "description": "One LLM provider — generates text, code, or commands; output consumed, not used to re-drive execution"},
    {"level": 2, "label": "Multi-Provider", "description": "Two or more providers, or refusal-resilient fallback chain across models"},
    {"level": 3, "label": "Command Dispatch", "description": "LLM selects tools or commands in a structured loop — results NOT returned to model"},
    {"level": 4, "label": "Closed-Loop Agentic", "description": "Tool results returned to model after each step; LLM adapts and re-selects — operator sets goal, LLM executes end-to-end"},
]

_A7_FAMILY_DATA: dict[str, dict] = {
    "PANDORA":  {"level": 1, "providers": ["OpenAI"], "key_custody": "Operator (hardcoded)", "lm_purpose": "Content generation (defacement)", "gray": False, "mode": "generative"},
    "TWINSPIN": {"level": 2, "providers": ["DeepSeek", "MiniMax"], "key_custody": "User-supplied", "lm_purpose": "Caption rewriting + image gen", "gray": True, "mode": "generative"},
    "WEIBOSPIN":{"level": 1, "providers": ["DeepSeek"], "key_custody": "User-supplied", "lm_purpose": "Comment generation", "gray": True, "mode": "generative"},
    "QUARK":    {"level": 1, "providers": ["Gemini"], "key_custody": "Operator (hardcoded)", "lm_purpose": "NL command interface", "gray": True, "mode": "directive"},
    "SPECTRAL": {"level": 3, "providers": ["Groq"], "key_custody": "Operator (hardcoded)", "lm_purpose": "Defense evasion command selection (blind 20-step loop)", "gray": False, "mode": "directive"},
    "NEPTUNE":  {"level": 1, "providers": ["Ollama", "Anthropic", "Gemini", "DeepSeek"], "key_custody": "User-supplied", "lm_purpose": "Disjoint (support chatbot)", "gray": True, "mode": "generative"},
    "LAMEHUG":  {"level": 1, "providers": ["HuggingFace/Hyperbolic"], "key_custody": "Stolen credentials", "lm_purpose": "Recon command generation", "gray": False, "mode": "generative"},
    "WURM":     {"level": 1, "providers": ["OpenAI"], "key_custody": "None (staged)", "lm_purpose": "C2 code generation (staged)", "gray": False, "mode": "generative"},
    "VOLTA":    {"level": 2, "providers": ["OpenRouter (claude-opus-4.6 / kimi-k2 / gemini-2.5-flash)"], "key_custody": "Operator (hardcoded)", "lm_purpose": "Victim profiling / monetization-ranked dossier", "gray": False, "mode": "generative"},
    "ZFLAG":    {"level": 3, "providers": ["Ollama", "OpenAI", "Anthropic", "Gemini", "OpenRouter"], "key_custody": "User-pasted (session only)", "lm_purpose": "NL → JSON action dispatch (Roblox memory injector)", "gray": True, "mode": "directive"},
    "C2AGENT":  {"level": 4, "providers": ["Proxied (agent.x90.dev)"], "key_custody": "Operator (server-side)", "lm_purpose": "Autonomous engagement execution (40-step closed loop)", "gray": False, "mode": "directive"},
}

# Reverse lookup: family → archetype(s)
_FAMILY_ARCHETYPES: dict[str, list[str]] = {}
for _aid, _fams in ARCHETYPE_MAP.items():
    for _f in _fams:
        _FAMILY_ARCHETYPES.setdefault(_f, []).append(_aid)


def _query_analytics(db: Path) -> dict[str, Any]:
    """Run all analytics aggregation queries and return a single payload."""
    result: dict[str, Any] = {}

    with sqlite3.connect(db) as conn:
        conn.row_factory = sqlite3.Row

        # 1. Attribution funnel
        total = conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0]
        t1_hits = conn.execute("SELECT COUNT(DISTINCT sample_sha256) FROM rule_matches WHERE tier='T1'").fetchone()[0]
        t2_hits = conn.execute("SELECT COUNT(DISTINCT sample_sha256) FROM rule_matches WHERE tier='T2'").fetchone()[0]
        t3_attributed = conn.execute("SELECT COUNT(DISTINCT sample_sha256) FROM rule_matches WHERE tier='T3'").fetchone()[0]
        families_seeded = conn.execute("SELECT COUNT(DISTINCT family_name) FROM known_seeds").fetchone()[0]
        seeds_count = conn.execute("SELECT COUNT(DISTINCT sha256) FROM known_seeds").fetchone()[0]
        result["attribution_funnel"] = {
            "total": total, "t1_hits": t1_hits, "t2_hits": t2_hits,
            "t3_attributed": t3_attributed, "families_seeded": families_seeded,
            "seeds_count": seeds_count,
        }

        # 2. Archetype distribution
        # Get T3 sample counts per family (from rule names)
        t3_family_counts: dict[str, int] = {}
        for row in conn.execute(
            "SELECT rule_name, COUNT(DISTINCT sample_sha256) AS cnt FROM rule_matches WHERE tier='T3' GROUP BY rule_name"
        ).fetchall():
            rn = row["rule_name"]
            if rn.startswith("T3-") and "_" in rn:
                fam = rn[3:].split("_")[0]
                t3_family_counts[fam] = t3_family_counts.get(fam, 0) + row["cnt"]

        # Get T2 signal counts per rule
        t2_rule_counts: dict[str, int] = {}
        for row in conn.execute(
            "SELECT rule_name, COUNT(DISTINCT sample_sha256) AS cnt FROM rule_matches WHERE tier='T2' GROUP BY rule_name"
        ).fetchall():
            t2_rule_counts[row["rule_name"]] = row["cnt"]

        archetypes = []
        for aid in sorted(ARCHETYPE_MAP.keys(), key=lambda x: int(x[1:])):
            families = ARCHETYPE_MAP[aid]
            t3_confirmed = sum(t3_family_counts.get(f, 0) for f in families)
            # Sum T2 signal for this archetype
            t2_signal = 0
            for rname, arch_list in _T2_ARCHETYPE_SIGNAL.items():
                if aid in arch_list:
                    t2_signal += t2_rule_counts.get(rname, 0)
            archetypes.append({
                "id": aid,
                "name": ARCHETYPE_NAMES.get(aid, aid),
                "families": families,
                "family_count": len(families),
                "t2_signal_samples": t2_signal,
                "t3_confirmed_samples": t3_confirmed,
            })
        result["archetype_distribution"] = {"archetypes": archetypes}

        # 3. Corpus timeline — keyed to collected_at (when CAIRN pulled the sample),
        # not first_seen (when the malware first appeared on VT). first_seen can predate
        # the project by years and produces a misleading 2008–2026 x-axis.
        month_data: dict[str, dict] = {}
        for row in conn.execute("""
            SELECT SUBSTR(collected_at, 1, 7) AS month,
                   COUNT(*) AS total,
                   SUM(CASE WHEN sha256 IN (SELECT DISTINCT sample_sha256 FROM rule_matches WHERE tier='T2') THEN 1 ELSE 0 END) AS t2_hits
            FROM samples WHERE collected_at IS NOT NULL
            GROUP BY month ORDER BY month
        """).fetchall():
            month_data[row["month"]] = {"month": row["month"], "total": row["total"],
                                        "t2_hits": row["t2_hits"], "attributed": 0}

        # Cumulative T3 family attribution: count each family once (deduplicated by name
        # prefix — e.g. ACELOADER's three rules collapse to one family), at the month of
        # its earliest collected sample. Apply the same aliases as the graph builder so
        # that alias targets (e.g. PROMPTSTEAL→LAMEHUG) don't inflate the count.
        _FAMILY_ALIASES: dict[str, str] = {"PROMPTSTEAL": "LAMEHUG"}
        seen_families: set[str] = set()
        families_by_month: dict[str, int] = {}
        for row in conn.execute("""
            SELECT SUBSTR(rm.rule_name, 4,
                          INSTR(SUBSTR(rm.rule_name, 4), '_') - 1) AS family,
                   MIN(SUBSTR(s.collected_at, 1, 7)) AS first_month
            FROM rule_matches rm
            JOIN samples s ON rm.sample_sha256 = s.sha256
            WHERE rm.tier = 'T3' AND s.collected_at IS NOT NULL
            GROUP BY family
        """).fetchall():
            m = row["first_month"]
            canonical = _FAMILY_ALIASES.get(row["family"], row["family"])
            if m and canonical not in seen_families:
                seen_families.add(canonical)
                families_by_month[m] = families_by_month.get(m, 0) + 1

        cumulative_total = 0
        cumulative_t2 = 0
        cumulative_families = 0
        months = []
        for month in sorted(month_data):
            cumulative_total += month_data[month]["total"]
            cumulative_t2 += month_data[month]["t2_hits"]
            cumulative_families += families_by_month.get(month, 0)
            months.append({
                "month": month,
                "total": cumulative_total,
                "t2_hits": cumulative_t2,
                "attributed": cumulative_families,
            })

        result["corpus_timeline"] = {"months": months}

        # 4. Rule yield
        rules = []
        for row in conn.execute("""
            SELECT rm.rule_name, rm.tier,
                   COUNT(DISTINCT rm.sample_sha256) AS total_hits,
                   SUM(CASE WHEN s.detections >= 10 THEN 1 ELSE 0 END) AS high_det,
                   SUM(CASE WHEN s.detections BETWEEN 3 AND 9 THEN 1 ELSE 0 END) AS med_det,
                   SUM(CASE WHEN s.detections < 3 THEN 1 ELSE 0 END) AS low_det
            FROM rule_matches rm
            JOIN samples s ON rm.sample_sha256 = s.sha256
            GROUP BY rm.rule_name, rm.tier
            ORDER BY rm.tier, total_hits DESC
        """).fetchall():
            rules.append({
                "name": row["rule_name"], "tier": row["tier"],
                "total_hits": row["total_hits"], "high_det": row["high_det"],
                "med_det": row["med_det"], "low_det": row["low_det"],
            })
        result["rule_yield"] = {"rules": rules}

        # 5. Detection distribution
        bands = []
        for row in conn.execute("""
            SELECT CASE
              WHEN detections = 0 THEN '0'
              WHEN detections BETWEEN 1 AND 4 THEN '1-4'
              WHEN detections BETWEEN 5 AND 9 THEN '5-9'
              WHEN detections BETWEEN 10 AND 19 THEN '10-19'
              WHEN detections BETWEEN 20 AND 39 THEN '20-39'
              ELSE '40+' END AS band,
              COUNT(*) AS count
            FROM samples GROUP BY band ORDER BY MIN(detections)
        """).fetchall():
            bands.append({"band": row["band"], "count": row["count"]})
        result["detection_distribution"] = {"bands": bands}

        # 6. Family pipeline (from filesystem + DB)
        # Get seed counts per family
        seed_counts: dict[str, int] = {}
        for row in conn.execute("SELECT family_name, COUNT(*) AS cnt FROM known_seeds GROUP BY family_name").fetchall():
            seed_counts[row["family_name"]] = row["cnt"]

        # 7. File type / platform distribution
        platform_counts: dict[str, int] = {}
        for row in conn.execute("SELECT file_type, raw_json FROM samples").fetchall():
            ft = row["file_type"] or ""
            platform = ft  # default to raw file_type
            if ft in ("Win32 EXE", "Win32 DLL"):
                try:
                    raw = json.loads(row["raw_json"])
                    attrs = raw.get("attributes") or {}
                    pe = attrs.get("pe_info") or {}
                    il = pe.get("import_list") or []
                    libs = [str(e.get("library_name", "")).lower() for e in il if isinstance(e, dict)]
                    if any("python" in l for l in libs):
                        platform = "Python (PE)"
                    elif attrs.get("dot_net_assembly"):
                        platform = ".NET"
                    elif attrs.get("goresym"):
                        platform = "Go (PE)"
                    else:
                        platform = "Windows PE"
                except (TypeError, ValueError):
                    platform = "Windows PE"
            elif ft == "ELF":
                platform = "ELF"
            elif ft == "Python":
                platform = "Python"
            elif ft == "Powershell":
                platform = "PowerShell"
            elif ft == "Android":
                platform = "Android"
            elif ft in ("JavaScript", "VBA", "Shell script", "Text"):
                platform = ft
            else:
                platform = "Other"
            platform_counts[platform] = platform_counts.get(platform, 0) + 1
        result["file_type_distribution"] = {
            "platforms": [{"platform": k, "count": v} for k, v in
                          sorted(platform_counts.items(), key=lambda x: -x[1])]
        }

        # 8. Rule × month heatmap (T2+T3 only, last 36 months)
        heatmap_rows = []
        for row in conn.execute("""
            SELECT rm.rule_name, rm.tier,
                   SUBSTR(s.first_seen, 1, 7) AS month,
                   COUNT(*) AS cnt
            FROM rule_matches rm
            JOIN samples s ON rm.sample_sha256 = s.sha256
            WHERE s.first_seen IS NOT NULL AND rm.tier IN ('T2', 'T3')
            GROUP BY rm.rule_name, month
            ORDER BY rm.tier, rm.rule_name, month
        """).fetchall():
            heatmap_rows.append({
                "rule": row["rule_name"], "tier": row["tier"],
                "month": row["month"], "count": row["cnt"],
            })
        result["rule_time_heatmap"] = {"cells": heatmap_rows}

        # 9. Sample scatter (detection × first_seen, max tier, family)
        scatter_rows = []
        for row in conn.execute("""
            SELECT s.sha256, s.first_seen, s.detections, s.name,
                   MAX(CASE WHEN rm.tier='T3' THEN 3 WHEN rm.tier='T2' THEN 2
                            WHEN rm.tier='T1' THEN 1 ELSE 0 END) AS max_tier,
                   GROUP_CONCAT(DISTINCT CASE WHEN rm.tier='T3' THEN
                       SUBSTR(rm.rule_name, 4, INSTR(SUBSTR(rm.rule_name, 4), '_') - 1)
                   END) AS family
            FROM samples s
            LEFT JOIN rule_matches rm ON s.sha256 = rm.sample_sha256
            WHERE s.first_seen IS NOT NULL
            GROUP BY s.sha256
        """).fetchall():
            scatter_rows.append({
                "sha": row["sha256"][:12],
                "fs": row["first_seen"][:10] if row["first_seen"] else None,
                "det": row["detections"],
                "tier": row["max_tier"],
                "fam": row["family"],
                "name": (row["name"] or "")[:40],
            })
        result["sample_scatter"] = {"samples": scatter_rows}

    # Filesystem scan for report status
    published: set[str] = set()
    if _FAMILIES_DIR.is_dir():
        published = {f.replace('.md', '') for f in os.listdir(_FAMILIES_DIR) if f.endswith('.md') and f != 'A3_Trends.md'}
    confirmed: set[str] = set()
    if _CONFIRMED_DIR.is_dir():
        confirmed = {f.replace('.md', '') for f in os.listdir(_CONFIRMED_DIR) if f.endswith('.md')}
    pending_analysis: set[str] = set()
    if _ANALYSIS_DIR.is_dir():
        pending_analysis = {f.replace('.md', '') for f in os.listdir(_ANALYSIS_DIR) if f.endswith('.md')} - confirmed
    retracted = _retracted_families()

    all_families = published | confirmed | pending_analysis | retracted

    # Get first_seen of the earliest-registered seed per family.
    # Uses the seed with the earliest created_at (CAIRN registration date) — this is the
    # seed that drove the original family confirmation. Avoids anchoring on pre-AI ancestor
    # variants added later as historical context (e.g. WEIBOSPIN v5 from 2021, registered
    # after the AI-bearing v6 seed).
    family_earliest: dict[str, str] = {}
    with sqlite3.connect(db) as conn:
        conn.row_factory = sqlite3.Row
        for row in conn.execute("""
            SELECT sub.family_name, s.first_seen AS earliest
            FROM (
                SELECT family_name, sha256, MIN(created_at) AS earliest_created
                FROM known_seeds GROUP BY family_name
            ) sub
            JOIN samples s ON sub.sha256 = s.sha256
            WHERE s.first_seen IS NOT NULL
        """).fetchall():
            family_earliest[row["family_name"]] = row["earliest"]

    families_list = []
    for name in sorted(all_families):
        if name in retracted:
            status = "retracted"
        elif name in published:
            status = "published"
        elif name in confirmed:
            status = "confirmed"
        else:
            status = "pending_re"
        archs = _FAMILY_ARCHETYPES.get(name, [])
        families_list.append({
            "name": name,
            "status": status,
            "archetype": ", ".join(archs) if archs else None,
            "seeds": seed_counts.get(name, 0),
            "t3_hits": t3_family_counts.get(name, 0),
            "is_gray": name in GRAY_FAMILIES,
            "earliest_seen": family_earliest.get(name),
        })

    result["family_pipeline"] = {
        "families": families_list,
        "published": len(published),
        "confirmed": len(confirmed),
        "pending_re": len(pending_analysis),
        "retracted": len(retracted),
        "total_seeds": sum(seed_counts.values()),
    }

    return result


def _query_frontier(db: Path) -> dict[str, Any]:
    """Frontier progression analytics — archetype density, velocity, provider diversity, A7 ladder."""
    result: dict[str, Any] = {}

    with sqlite3.connect(db) as conn:
        conn.row_factory = sqlite3.Row

        # 1. Archetype density over time — family first-confirmed dates by archetype
        # Use first_seen of the earliest-registered seed (by CAIRN created_at) as proxy
        # for first-confirmed. Avoids anchoring on pre-AI ancestor variants added as
        # historical context (e.g. WEIBOSPIN v5 from 2021).
        family_dates: dict[str, str | None] = {}
        for row in conn.execute("""
            SELECT sub.family_name, s.first_seen AS earliest
            FROM (
                SELECT family_name, sha256, MIN(created_at) AS earliest_created
                FROM known_seeds GROUP BY family_name
            ) sub
            JOIN samples s ON sub.sha256 = s.sha256
            WHERE s.first_seen IS NOT NULL
        """):
            family_dates[row["family_name"]] = row["earliest"]

        density_archetypes = []
        for aid in sorted(ARCHETYPE_MAP.keys(), key=lambda a: int(a[1:])):
            families = []
            for fam in ARCHETYPE_MAP.get(aid, []):
                fc = family_dates.get(fam)
                if fc:
                    families.append({"name": fam, "first_confirmed": fc[:10]})
            density_archetypes.append({
                "id": aid,
                "color": ARCHETYPE_COLORS.get(aid, "#5a6070"),
                "families": sorted(families, key=lambda f: f["first_confirmed"]),
            })
        result["archetype_density"] = {"archetypes": density_archetypes}

        # 2. Variant velocity — cumulative sample count per archetype over time
        # Get all months
        months_rows = conn.execute("""
            SELECT DISTINCT SUBSTR(first_seen, 1, 7) AS month
            FROM samples WHERE first_seen IS NOT NULL
            ORDER BY month
        """).fetchall()
        months = [r["month"] for r in months_rows]

        # Build family→archetype lookup
        fam_to_arch: dict[str, str] = {}
        for aid, fams in ARCHETYPE_MAP.items():
            for f in fams:
                if f not in fam_to_arch:  # first archetype wins for multi-assigned
                    fam_to_arch[f] = aid

        # Get per-month sample counts by archetype (via T3 seeds)
        velocity_data: dict[str, list[int]] = {aid: [0] * len(months) for aid in sorted(ARCHETYPE_MAP.keys(), key=lambda a: int(a[1:]))}
        for row in conn.execute("""
            SELECT ks.family_name, SUBSTR(s.first_seen, 1, 7) AS month, COUNT(*) AS cnt
            FROM known_seeds ks
            JOIN samples s ON ks.sha256 = s.sha256
            WHERE s.first_seen IS NOT NULL
            GROUP BY ks.family_name, month
        """):
            aid = fam_to_arch.get(row["family_name"])
            if aid and row["month"] in months:
                idx = months.index(row["month"])
                velocity_data[aid][idx] += row["cnt"]

        # Also count T3 rule matches (not just seeds) for broader signal
        for row in conn.execute("""
            SELECT rm.rule_name, SUBSTR(s.first_seen, 1, 7) AS month, COUNT(DISTINCT rm.sample_sha256) AS cnt
            FROM rule_matches rm
            JOIN samples s ON rm.sample_sha256 = s.sha256
            WHERE rm.tier = 'T3' AND s.first_seen IS NOT NULL
            GROUP BY rm.rule_name, month
        """):
            # Map rule to archetype via family
            rule_name = row["rule_name"]
            # Extract family from rule name: T3-FAMILY_Description
            parts = rule_name.replace("T3-", "").split("_", 1)
            fam = parts[0] if parts else ""
            aid = fam_to_arch.get(fam)
            if aid and row["month"] in months:
                idx = months.index(row["month"])
                # Use max of seed count and rule count to avoid double-counting
                velocity_data[aid][idx] = max(velocity_data[aid][idx], row["cnt"])

        # Trim leading zero months — corpus contains old samples with no AI hits
        first_hit = next((i for i, m in enumerate(months) if any(velocity_data[aid][i] > 0 for aid in velocity_data)), 0)
        if first_hit > 0:
            months = months[first_hit:]
            for aid in velocity_data:
                velocity_data[aid] = velocity_data[aid][first_hit:]

        # Convert to cumulative
        vel_archetypes = []
        for aid in sorted(ARCHETYPE_MAP.keys(), key=lambda a: int(a[1:])):
            counts = velocity_data[aid]
            cumulative = []
            total = 0
            for c in counts:
                total += c
                cumulative.append(total)
            if total > 0:  # Only include archetypes with data
                vel_archetypes.append({
                    "id": aid,
                    "color": ARCHETYPE_COLORS.get(aid, "#5a6070"),
                    "counts": cumulative,
                })
        result["variant_velocity"] = {"months": months, "archetypes": vel_archetypes}

        # 3. Provider diversity — provider usage per archetype
        # Derive from provider_references stored in raw_json for T3-matched samples
        all_providers: set[str] = set()
        arch_providers: dict[str, dict[str, int]] = {aid: {} for aid in ARCHETYPE_MAP}

        for row in conn.execute("""
            SELECT rm.rule_name, s.raw_json
            FROM rule_matches rm
            JOIN samples s ON rm.sample_sha256 = s.sha256
            WHERE rm.tier = 'T3'
        """):
            raw = json.loads(row["raw_json"]) if row["raw_json"] else {}
            providers = (raw.get("cairn") or {}).get("provider_references", [])
            rule_name = row["rule_name"]
            parts = rule_name.replace("T3-", "").split("_", 1)
            fam = parts[0] if parts else ""
            aid = fam_to_arch.get(fam)
            if aid:
                for p in providers:
                    all_providers.add(p)
                    arch_providers[aid][p] = arch_providers[aid].get(p, 0) + 1

        sorted_providers = sorted(all_providers)
        prov_archetypes = []
        for aid in sorted(ARCHETYPE_MAP.keys(), key=lambda a: int(a[1:])):
            counts = [arch_providers[aid].get(p, 0) for p in sorted_providers]
            if sum(counts) > 0:
                prov_archetypes.append({
                    "id": aid,
                    "color": ARCHETYPE_COLORS.get(aid, "#5a6070"),
                    "counts": counts,
                })
        result["provider_diversity"] = {"providers": sorted_providers, "archetypes": prov_archetypes}

        # 4. A7 sophistication ladder
        a7_families = []
        for fam, data in _A7_FAMILY_DATA.items():
            a7_families.append({
                "name": fam,
                "color": ARCHETYPE_COLORS.get("A7", "#4fef8e"),
                "level": data["level"],
                "providers": ", ".join(data["providers"]),
                "key_custody": data["key_custody"],
                "lm_purpose": data["lm_purpose"],
                "gray": data["gray"],
                "mode": data["mode"],
            })
        # Sort: directive before generative at same level, then level desc, then name
        a7_families.sort(key=lambda f: (-f["level"], f["mode"] == "generative", f["name"]))
        result["a7_ladder"] = {"levels": _A7_LEVELS, "families": a7_families}

    return result


# ---------------------------------------------------------------------------
# HTTP request handler
# ---------------------------------------------------------------------------

class _Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:  # silence access log
        pass

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"

        if path == "/":
            self._serve_html()
        elif path in ("/logo.svg", "/logo.png"):
            self._serve_logo()
        elif path == "/favicon.png":
            self._serve_favicon()
        elif path == "/api/graph":
            self._serve_json(build_explorer_graph(_CORPUS_PATH or settings().database_path))
        elif path == "/api/projections":
            self._serve_projections()
        elif path == "/api/samples":
            self._serve_json(self._query_samples())
        elif path.startswith("/api/sample/"):
            sha256 = path[len("/api/sample/"):]
            self._serve_json(self._query_sample(sha256))
        elif path == "/api/rules":
            self._serve_json(self._get_rules())
        elif path == "/api/filters":
            self._serve_json(self._get_filters())
        elif path == "/api/analytics":
            self._serve_json(_query_analytics(_CORPUS_PATH or settings().database_path))
        elif path == "/api/analytics/frontier":
            self._serve_json(_query_frontier(_CORPUS_PATH or settings().database_path))
        elif path.startswith("/api/family/"):
            self._serve_family_report(path[len("/api/family/"):])
        else:
            self.send_error(404)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        length = int(self.headers.get("Content-Length", 0))
        raw_body = self.rfile.read(length)
        try:
            body = json.loads(raw_body)
        except (ValueError, TypeError):
            self._serve_error(400, "Invalid JSON body")
            return

        if path == "/api/rules":
            self._save_rules(body)
        elif path == "/api/filters":
            self._save_filters(body)
        else:
            self.send_error(404)

    # ------------------------------------------------------------------

    def _serve_html(self) -> None:
        from cairn.explorer_ui import HTML
        from cairn import __version__
        import hashlib
        # Cache-bust the logo URL so switching between project instances shows the right logo
        logo_hash = ""
        if _LOGO_PATH.exists():
            logo_hash = hashlib.md5(_LOGO_PATH.read_bytes()).hexdigest()[:8]
        logo_ext = _LOGO_PATH.suffix  # .png or .svg
        html = HTML.replace('/logo.svg"', f'/logo{logo_ext}?v={logo_hash}"')
        html = html.replace('<!-- CAIRN_VERSION -->', f'v{__version__}')
        body = html.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _serve_projections(self) -> None:
        from cairn.corpus import Corpus
        db = _CORPUS_PATH or settings().database_path
        corpus = Corpus(db)
        rows = corpus.load_projections()
        if not rows:
            self._serve_json([])
            return
        retracted = _retracted_families()
        # Lightweight family lookup via T3 rule_matches
        with sqlite3.connect(db) as conn:
            conn.row_factory = sqlite3.Row
            family_map: dict[str, str] = {}
            for frow in conn.execute(
                "SELECT sample_sha256, rule_name FROM rule_matches WHERE tier = 'T3'"
            ).fetchall():
                sha = frow["sample_sha256"]
                rn = frow["rule_name"]
                if sha not in family_map and rn.startswith("T3-") and "_" in rn:
                    family = rn[3:].split("_")[0]
                    if family not in retracted:
                        family_map[sha] = family
        self._serve_json([{**r, "family": family_map.get(r["sha256"])} for r in rows])

    def _serve_logo(self) -> None:
        if not _LOGO_PATH.exists():
            self.send_error(404)
            return
        body = _LOGO_PATH.read_bytes()
        self.send_response(200)
        ct = "image/png" if _LOGO_PATH.suffix == ".png" else "image/svg+xml"
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(body)

    def _serve_favicon(self) -> None:
        if not _FAVICON_PATH.exists():
            self.send_error(404)
            return
        body = _FAVICON_PATH.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "image/png")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "public, max-age=86400")
        self.end_headers()
        self.wfile.write(body)

    def _serve_json(self, payload: Any) -> None:
        body = json.dumps(payload, default=str).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def _serve_error(self, code: int, message: str) -> None:
        body = json.dumps({"error": message}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    # ------------------------------------------------------------------

    def _get_rules(self) -> dict[str, Any]:
        text = _RULES_PATH.read_text(encoding="utf-8")
        rules = _parse_yara_rules(text)

        # Attach hit counts from rule_matches table
        try:
            db = _CORPUS_PATH or settings().database_path
            with sqlite3.connect(db) as conn:
                counts = {
                    row[0]: row[1]
                    for row in conn.execute(
                        "SELECT rule_name, COUNT(DISTINCT sample_sha256) FROM rule_matches GROUP BY rule_name"
                    ).fetchall()
                }
                # Seed validation status: latest validation_status per seed per rule
                seed_stats: dict[str, dict[str, int]] = {}
                for vrow in conn.execute(
                    """SELECT rule_name, validation_status FROM validation_results vr1
                       WHERE validated_at = (
                           SELECT MAX(validated_at) FROM validation_results vr2
                           WHERE vr2.seed_sha256 = vr1.seed_sha256
                           AND vr2.rule_name = vr1.rule_name
                       )
                       AND validation_status != 'not_tested'"""
                ).fetchall():
                    rn, vstatus = vrow[0], vrow[1]
                    if rn not in seed_stats:
                        seed_stats[rn] = {"total": 0, "pass": 0}
                    seed_stats[rn]["total"] += 1
                    if vstatus == "pass":
                        seed_stats[rn]["pass"] += 1
            for r in rules:
                r["hit_count"] = counts.get(r["name"], 0)
                stats = seed_stats.get(r["name"])
                if stats:
                    r["seed_count"] = stats["total"]
                    r["seed_status"] = "pass" if stats["pass"] == stats["total"] else "fail"
                else:
                    r["seed_count"] = 0
                    r["seed_status"] = None
        except Exception:
            for r in rules:
                r.setdefault("hit_count", 0)
                r.setdefault("seed_status", None)
                r.setdefault("seed_count", 0)

        return {"content": text, "rules": rules}

    def _get_filters(self) -> dict[str, Any]:
        from cairn.config import load_acquisition_filters
        text = _FILTERS_PATH.read_text(encoding="utf-8")
        filters = [
            {
                "name": f.name,
                "slug": f.slug,
                "category": f.category,
                "description": f.description,
                "query_text": f.query_text,
                "enabled": f.enabled,
                "default_limit": f.default_limit,
                "min_detections": f.min_detections,
            }
            for f in load_acquisition_filters()
        ]
        return {"content": text, "filters": filters}

    def _save_rules(self, body: dict[str, Any]) -> None:
        content = body.get("content")
        if not isinstance(content, str):
            self._serve_error(400, "Missing 'content' field")
            return
        tmp = _RULES_PATH.with_suffix(".yar.tmp")
        tmp.write_text(content, encoding="utf-8")
        tmp.rename(_RULES_PATH)
        self._serve_json({"ok": True})

    def _save_filters(self, body: dict[str, Any]) -> None:
        content = body.get("content")
        if not isinstance(content, str):
            self._serve_error(400, "Missing 'content' field")
            return
        tmp = _FILTERS_PATH.with_suffix(".yaml.tmp")
        tmp.write_text(content, encoding="utf-8")
        tmp.rename(_FILTERS_PATH)
        self._serve_json({"ok": True})

    def _serve_family_report(self, family: str) -> None:
        if not re.fullmatch(r'[A-Z0-9_]+', family):
            self.send_error(400)
            return
        # Fallback chain: published → confirmed → analysis
        for dir_path, tier in [
            (_FAMILIES_DIR, "published"),
            (_CONFIRMED_DIR, "confirmed"),
            (_ANALYSIS_DIR, "analysis"),
        ]:
            md_path = dir_path / f"{family}.md"
            if md_path.exists():
                self._serve_json({
                    "markdown": md_path.read_text(encoding="utf-8"),
                    "exists": True,
                    "tier": tier,
                })
                return
        self._serve_json({"markdown": None, "exists": False})

    # ------------------------------------------------------------------

    def _query_samples(self) -> list[dict[str, Any]]:
        db = _CORPUS_PATH or settings().database_path
        retracted = _retracted_families()
        with sqlite3.connect(db) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("""
                SELECT s.sha256, s.name, s.file_type, s.first_seen, s.detections,
                       s.tags_json, s.vt_url,
                       GROUP_CONCAT(DISTINCT rm.rule_name) AS rule_names,
                       GROUP_CONCAT(DISTINCT CASE WHEN rm.tier='T3' THEN rm.rule_name END) AS t3_rules
                FROM samples s
                LEFT JOIN rule_matches rm ON s.sha256 = rm.sample_sha256
                GROUP BY s.sha256
                ORDER BY s.detections DESC
            """).fetchall()
        result = []
        for row in rows:
            d = dict(row)
            d["tags"] = json.loads(d.pop("tags_json") or "[]")
            t3 = d.pop("t3_rules") or ""
            family = None
            for rn in t3.split(","):
                rn = rn.strip()
                if rn.startswith("T3-") and "_" in rn:
                    f = rn[3:].split("_")[0]
                    if f not in retracted:
                        family = f
                        break
            d["family"] = family
            d["rule_names"] = [r.strip() for r in (d["rule_names"] or "").split(",") if r.strip()]
            result.append(d)
        return result

    def _query_sample(self, sha256: str) -> dict[str, Any]:
        db = _CORPUS_PATH or settings().database_path
        with sqlite3.connect(db) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM samples WHERE sha256 = ?", (sha256,)).fetchone()
            if not row:
                return {"error": "not found"}
            matches = [dict(r) for r in conn.execute(
                "SELECT * FROM rule_matches WHERE sample_sha256 = ?", (sha256,)
            ).fetchall()]
        d = dict(row)
        d["tags"] = json.loads(d.pop("tags_json") or "[]")
        raw = json.loads(d.get("raw_json") or "{}")
        attrs = raw.get("attributes") or {}
        rels = raw.get("relationships") or {}
        cairn_meta = raw.get("cairn") or {}
        d["pe_info"] = attrs.get("pe_info")
        d["exiftool"] = attrs.get("exiftool")
        d["sigma_analysis_results"] = attrs.get("sigma_analysis_results")
        d["names"] = attrs.get("names")
        d["embedded_urls"] = (rels.get("embedded_urls") or {}).get("data", [])
        d["provider_references"] = cairn_meta.get("provider_references", [])
        d["telemetry"] = cairn_meta.get("telemetry")
        d["rule_matches"] = matches
        # scan_text: reconstruct the full text the YARA engine runs against
        try:
            from cairn.vt import scan_text_from_vt_row
            from cairn.models import VTRow
            vt_row = VTRow(
                object_id=sha256,
                attributes=attrs,
                relationships=rels,
                raw=raw,
            )
            d["scan_text"] = scan_text_from_vt_row(vt_row)
        except Exception:
            d["scan_text"] = ""
        # raw_json kept in d for the raw viewer — it's a JSON string
        return d


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _find_free_port(preferred: int) -> int:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", preferred))
            return preferred
    except OSError:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]


def serve(port: int = 8421, corpus_path: Path | None = None, open_browser: bool = True) -> None:
    global _CORPUS_PATH
    _CORPUS_PATH = corpus_path or settings().database_path

    port = _find_free_port(port)
    server = HTTPServer(("127.0.0.1", port), _Handler)
    url = f"http://127.0.0.1:{port}"
    print(f"CAIRN Explorer → {url}  (Ctrl-C to stop)")

    if open_browser:
        threading.Timer(0.3, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
