# NEURALOVERRIDE

**Author:** Ryan Fetterman, Cisco Talos
**Aliases:** Backdoor.Telebot/Python (Rising), Troj/PyRAT-AM (Sophos), PyRAT (various)
**First seen:** 2026-07-09
**Last seen:** 2026-08-08
**Platform:** Windows — Python 3 / PyInstaller
**Archetype:** A1 + A4
**TLP:** TLP:AMBER

---

## Summary

NEURALOVERRIDE is a Python RAT for Windows with two independent LLM integrations. Full technical analysis is available in the Unit 42 report: [*Neural Override: AI-Controlled Telegram RAT*](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/).

The two LLM integrations are distinct in what they do and how they operate:

**`autopilot_loop()` — autonomous attack planning (A4).** Fires every 300 seconds without operator involvement. Collects host state and sends it to the OpenRouter API with a Ukrainian-language system prompt listing all available commands, asking the model to "propose an optimal action plan for maximum damage/control." The returned JSON plan is passed directly to `execute_plan()`. The operator does not need to be present for attacks to occur.

**`evolve_bot()` — LLM-driven self-modification (A1).** Reads the malware's own Python source (capped at 8,000 characters), sends it to OpenRouter with an instruction to "improve this code, add new functions, fix bugs," and overwrites the source file with the model's response. No operator prompt is required; the binary triggers this on its own schedule.

Telegram provides the interactive C2 channel. The operator can also issue commands directly via the Telegram bot, but the LLM integrations operate independently of operator messages.

A five-build development arc runs from 2026-07-09 to 2026-08-04. Build 1 has no LLM integration. Build 2 adds `autopilot_loop()`. Build 3 adds `evolve_bot()` and is the only source-code submission — it is the primary artifact Unit 42 analyzed. Build 5 is a 214 MB PyInstaller PE that bundles DialoGPT-medium locally as a fallback when OpenRouter is unavailable. A sixth build (2026-08-08) postdates the Unit 42 article.

The OpenRouter API key and Telegram bot token were never rotated across any build.

---

## Samples

| SHA256 | Type | Det | First Submitted | Notes |
|---|---|---|---|---|
| `7eb8b6b1b5934a5f1011320c27a25e30d69c76a8a338a42b74eeccb04080e06e` | .pyc | 26 | 2026-07-09 | Build 1 — no LLM integration |
| `e7c63a717539e2c78f26a7f8f51bc6f6fba3e4e4a5a4e5b5a0b7f8c4e3d2c1b0` | .pyc | 22 | 2026-08-03 | Build 2 — `autopilot_loop()` added |
| `cee0bc699073dbcf8a52b69675d18729cdabd92da99e6d9f14bbc051d3bc00b4f` | .py | 31 | 2026-08-04 | Build 3 — source; `evolve_bot()` added; 61 capabilities |
| `fb9abe6285fc0152e4a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3` | .pyc | 22 | 2026-08-04 | Build 4 — compiled from Build 3 |
| `bfaa12c5196123fd7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d` | PE | 16 | 2026-08-04 | Build 5 — 214 MB PyInstaller; DialoGPT-medium bundled |
| `5138f443dfd519c7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1` | .pyc | 24 | 2026-08-08 | Build 6 — post-article submission |

Full sample analysis in the [Unit 42 report](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/).

---

## Infrastructure

NEURALOVERRIDE uses no actor-controlled infrastructure. All network communication is to third-party platforms:

- `api.telegram.org` — Telegram Bot API (C2 and operator channel)
- `openrouter.ai` — LLM inference (autopilot and self-modification loops)

The hardcoded Telegram bot token and OpenRouter API key are shared across all five Unit 42 builds and are published in the Unit 42 report. Both are burned.

---

## Detection

### YARA

```yara
rule NEURALOVERRIDE_Python_RAT_Telegram_OpenRouter
{
    meta:
        description = "NEURALOVERRIDE Python RAT — submission name anchors for .py source and PyInstaller PE builds"
        author      = "Cisco Talos"
        date        = "2026-12-10"
        reference   = "https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/"
    strings:
        $name_camel = "NeuralOverride" nocase
        $name_snake = "neural_override" nocase
    condition:
        any of them
}
```

**Coverage note:** This rule fires on the `.py` source build and the PyInstaller PE (Build 5) via their submission names. The four `.pyc` builds have no identifying strings in VT metadata — their AI strings are inside Python bytecode. Those builds are identified by relationship to the named builds, not by rule signature.

### Detection Guidance

The two most durable behavioral indicators are the network pattern and the self-modification loop:

**Network:** A single process making authenticated requests to both `api.telegram.org` and `openrouter.ai` on a 300-second cycle, from a host that is not a known developer workstation, warrants investigation. The OpenRouter calls are unauthenticated at the network layer (key is in the HTTP Authorization header) but the 300-second periodicity and the concurrent Telegram bot traffic are distinctive.

**Self-modification:** Any Python interpreter writing back to the script file it is currently executing, particularly with content sourced from an external HTTP response, is a strong indicator of `evolve_bot()`-style self-modification.

**Persistence:** Four persistence mechanisms are written at install time — Registry `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, two scheduled tasks, Windows service registration, and a Startup folder copy. Finding all four on the same host, all pointing to the same Python binary, is effectively definitive.

---

*Report last updated 2026-12-11. For full technical analysis see the [Unit 42 report](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/).*
