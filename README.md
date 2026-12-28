# KeyShift

**If someone steals an encryption key, how many messages can they read, and how much does changing keys help?**

KeyShift encrypts 5,000 messages with AES-256-GCM, lets a simulated thief copy the sender's key at a random moment, and then lets the thief try to decrypt every message. A message only counts as exposed if the decryption really works.

![Messages exposed by each strategy](results/charts/1_exposure.png)

## Results

Mean of 10 runs of 5,000 messages. Full tables: [`results/summary.md`](results/summary.md).

| Strategy | Messages exposed | Worst run | Time per message |
|---|---|---|---|
| One fixed key | 5,000 (100%) | 5,000 | 6.0 µs |
| Four keys stacked on top of each other | 5,000 (100%) | 5,000 | 12.9 µs |
| New key for every message (hash ratchet) | 1,930 (38.6%) | 2,736 | 9.5 µs |
| New key every 500 messages | 500 (10.0%) | 500 | 6.3 µs |
| Ratchet plus a fresh key exchange every 100 messages | 60 (1.2%) | 88 | 10.6 µs |
| Ratchet plus a fresh key exchange when a detector raises an alarm | 6 (0.1%) | 16 | 16.2 µs |

1. **More layers do not help** if all the keys are stolen together.
2. **A ratchet protects the past, not the future.** Old messages stay safe, but the thief can follow the chain forward until a fresh secret is mixed in.
3. **Changing keys on an alarm limits the damage most,** and it costs the most time and the most key changes (302 per run).

## Limits

- The thief and the traffic signals are simulated. The detector (an Isolation Forest) sees four made-up signals per message, not real network data.
- The best result depends on how visible the thief is. With a very quiet thief, about 98 messages (2%) were exposed.
- The key exchange is X25519, which is not post-quantum.
- This is an experiment, not a library. Do not use it to protect real data.

## Run it

Needs Python 3.12 or newer.

```bash
python -m pip install -r requirements.txt
python -m pytest -q                      # 12 tests
python -m keyshift.experiment --quick    # short run, saved in results/quick/
python -m keyshift.experiment            # full run
python -m keyshift.charts                # redraw the charts
```

## Desktop demo

A small app that opens in your browser. Type a message and encrypt it twice: with the ratchet the key changes every time, with a fixed key it never does.

```bash
python -m pip install -r desktop/requirements.txt
python -m desktop.app
```

## Files

| Path | What it is |
|---|---|
| `keyshift/core.py` | encryption, ratchets and the key-change strategies |
| `keyshift/experiment.py` | the theft experiment |
| `keyshift/charts.py` | the charts |
| `desktop/` | the demo app |
| `results/` | recorded results and charts |
| `tests/` | automated tests |

## Author and AI use

Nazim Ahmed Taha Hanachi. University coursework, November 2026. The desktop demo was developed with AI assistance.
