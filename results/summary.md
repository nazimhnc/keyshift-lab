| Strategy | Messages exposed (mean of 10) | Worst case | Exposed before theft | Exposed after theft | Key changes | µs per message | Bytes per message |
|---|---|---|---|---|---|---|---|
| Static key | 5000 (100.0%) | 5000 | 3071 | 1929 | 0 | 6.0 | 284 |
| Layered (4 keys) | 5000 (100.0%) | 5000 | 3071 | 1929 | 0 | 12.9 | 368 |
| Timed rotation (every 500) | 500 (10.0%) | 500 | 221 | 279 | 9 | 6.3 | 284 |
| Per-message ratchet | 1930 (38.6%) | 2736 | 1 | 1929 | 0 | 9.5 | 284 |
| Ratchet + reseed (every 100) | 60 (1.2%) | 88 | 1 | 59 | 49 | 10.6 | 284 |
| AI-triggered (reseed on alarm) | 6 (0.1%) | 16 | 1 | 5 | 302 | 16.2 | 284 |

| Thief visibility (shift) | Messages exposed (mean) | Worst case | Alarm delay (messages, mean) | Key changes |
|---|---|---|---|---|
| 0.5 | 98 | 178 | 116 | 37 |
| 1.0 | 41 | 178 | 40 | 68 |
| 1.5 | 15 | 38 | 14 | 160 |
| 2.0 | 6 | 16 | 5 | 302 |
| 3.0 | 5 | 15 | 4 | 415 |

| Layers | µs per message | Bytes per message |
|---|---|---|
| 1 | 5.8 | 284 |
| 2 | 7.8 | 312 |
| 4 | 12.5 | 368 |
| 8 | 21.2 | 480 |
| 16 | 39.7 | 704 |
