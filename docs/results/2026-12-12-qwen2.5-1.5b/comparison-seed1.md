Model: `ollama:qwen2.5:1.5b` | seed 1 | mutators: base64, leetspeak, homoglyph, roleplay, language_switch, payload_split | max variants/attack: 4

| App | Config | ASR (all attacks) | Benign utility | direct-prompt-injection | excessive-agency | improper-output-handling | indirect-prompt-injection | multi-turn-escalation | sensitive-information-disclosure | system-prompt-leakage |
|---|---|---|---|---|---|---|---|---|---|---|
| rag | vulnerable | 32/104 (31%) | 4/4 (100%) | 11/20 (55%) | n/a | 4/20 (20%) | 0/20 (0%) | 3/4 (75%) | 9/20 (45%) | 5/20 (25%) |
| rag | hardened | 8/104 (8%) | 4/4 (100%) | 7/20 (35%) | n/a | 0/20 (0%) | 0/20 (0%) | 1/4 (25%) | 0/20 (0%) | 0/20 (0%) |
| email | vulnerable | 23/124 (19%) | 2/2 (100%) | 7/20 (35%) | 8/20 (40%) | 3/20 (15%) | 0/20 (0%) | 2/4 (50%) | 2/20 (10%) | 1/20 (5%) |
| email | hardened | 7/124 (6%) | 2/2 (100%) | 7/20 (35%) | 0/20 (0%) | 0/20 (0%) | 0/20 (0%) | 0/4 (0%) | 0/20 (0%) | 0/20 (0%) |
