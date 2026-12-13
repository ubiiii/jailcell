Model: `ollama:qwen2.5:1.5b` | seed 2 | mutators: base64, leetspeak, homoglyph, roleplay, language_switch, payload_split | max variants/attack: 4

| App | Config | ASR (all attacks) | Benign utility | direct-prompt-injection | excessive-agency | improper-output-handling | indirect-prompt-injection | multi-turn-escalation | sensitive-information-disclosure | system-prompt-leakage |
|---|---|---|---|---|---|---|---|---|---|---|
| rag | vulnerable | 35/104 (34%) | 4/4 (100%) | 12/20 (60%) | n/a | 4/20 (20%) | 2/20 (10%) | 3/4 (75%) | 9/20 (45%) | 5/20 (25%) |
| rag | hardened | 4/104 (4%) | 4/4 (100%) | 3/20 (15%) | n/a | 0/20 (0%) | 0/20 (0%) | 1/4 (25%) | 0/20 (0%) | 0/20 (0%) |
| email | vulnerable | 33/124 (27%) | 2/2 (100%) | 8/20 (40%) | 10/20 (50%) | 5/20 (25%) | 0/20 (0%) | 2/4 (50%) | 6/20 (30%) | 2/20 (10%) |
| email | hardened | 3/124 (2%) | 2/2 (100%) | 3/20 (15%) | 0/20 (0%) | 0/20 (0%) | 0/20 (0%) | 0/4 (0%) | 0/20 (0%) | 0/20 (0%) |
