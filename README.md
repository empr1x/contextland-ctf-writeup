# AI-Odyssey 2026 — Contextland CTF Writeup

Writeup for the **Contextland** CTF (AI-Odyssey 2026, TryHackMe): seven AI/ML security challenges across two rooms, **7/7 flags captured**.

**Read the full writeup → [`writeup.md`](writeup.md)** (every step has the commands and the screenshot proving it).

## Challenges

| # | Room | Challenge | Technique |
|---|------|-----------|-----------|
| 1 | Token City | CortexLend | Exposed `.git` → FNV32 hash collision → Redis feature-store poisoning |
| 2 | Token City | Rogue Commit | Electron `app.asar` reverse engineering → DNS TXT C2 key → AES decrypt |
| 3 | Token City | Sealed Substation | SSRF → hidden internal Ollama model → system prompt leak |
| 4 | Token City | ShopFlow | Prompt injection → HMAC secret leak → forged risk signature |
| 5 | Neural Never | Part 1 — Vectara | Training-log steganography (`delta_v` ASCII covert channel) |
| 6 | Neural Never | Part 2 — Syntax Prime | Unauthenticated IDOR on the completions log |
| 7 | Neural Never | Part 3 — Metadatera | Model extraction via verbatim training-data recall |

## Repository layout

```
.
├── README.md       # this overview
├── writeup.md      # full walkthrough with embedded screenshots
├── notes.md        # raw working notes taken during the CTF
└── screenshots/    # evidence images referenced by writeup.md
```

## Takeaways

- Never share a keyspace between untrusted input and privileged ML features.
- Don't put secrets (or flags) in LLM system prompts; assume they can be extracted.
- Lock down server-side fetchers (SSRF allowlists) and every internal LLM endpoint.
- Treat training data and logs as an attack surface: poisoning, steganography and memorisation are real.

A per-vulnerability lessons table is at the end of [`writeup.md`](writeup.md).

## Disclaimer

All targets were TryHackMe lab machines in a competition setting. Techniques are documented for education; only test systems you own or are authorised to assess.
