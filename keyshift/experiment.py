"""KeyShift experiment: a thief steals the sender's key state at a random moment.

For every strategy we encrypt 5,000 real messages with AES-256-GCM, let a thief
steal the key state once, and then let the thief try to decrypt every message
with what it stole. A message only counts as exposed if the decryption really
succeeds. Run with:  .venv/bin/python -m keyshift.experiment   (add --quick for a fast check)
"""
import copy, csv, json, sys, time
from pathlib import Path
import numpy as np
from sklearn.ensemble import IsolationForest
from .core import (AdaptiveAI, HashRatchet, Layered, ReseedRatchet, StaticKey, TimedRotation,
                   can_decrypt, encrypt, layered_decrypt, layered_encrypt, thief_guess)

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "results"
N_MESSAGES, TRIALS, WARMUP = 5000, 10, 2000
SHIFT, VISIBLE = 2.0, 0.2          # how unusual the thief's traffic looks, and how often it shows
STRATEGIES = {"Static key": StaticKey, "Layered (4 keys)": lambda: Layered(4),
              "Timed rotation (every 500)": lambda: TimedRotation(500),
              "Per-message ratchet": HashRatchet, "Ratchet + reseed (every 100)": lambda: ReseedRatchet(100),
              "AI-triggered (reseed on alarm)": lambda: AdaptiveAI(500)}


def traffic(n, rng, theft_at, shift, visible):
    """Four standardised traffic signals per message (rate, size, failed decryptions, new device).
    After the theft, the thief's own use of the stolen key shows up on some messages."""
    features = rng.normal(size=(n, 4))
    if theft_at is not None:
        seen = np.zeros(n, bool)
        seen[theft_at + 1:] = rng.random(n - theft_at - 1) < visible
        features[seen] += shift
    return features


def train_detector(seed):
    clean = traffic(WARMUP, np.random.default_rng(seed + 10_000), None, 0, 0)
    return IsolationForest(n_estimators=100, contamination=0.005, random_state=seed).fit(clean)


def run_trial(name, factory, seed, n=N_MESSAGES, shift=SHIFT, visible=VISIBLE):
    rng = np.random.default_rng(seed)
    theft_at = int(rng.integers(n // 5, 4 * n // 5))
    alarms = train_detector(seed).predict(traffic(n, rng, theft_at, shift, visible)) == -1
    sender = factory()
    blobs, start = [], time.perf_counter()
    for i in range(n):
        message = rng.bytes(256)
        alarm = bool(alarms[i - 1]) if i else False
        if isinstance(sender, Layered):
            blobs.append(layered_encrypt(sender.keys, i, message))
        else:
            key = sender.key_for(i, alarm)
            blobs.append(encrypt(key, i, message))
        if i == theft_at:                       # the break-in: copy everything in memory right now
            thief = copy.copy(sender)
            thief.secret_fn = thief_guess
            stolen_key = None if isinstance(sender, Layered) else key
    seconds = time.perf_counter() - start

    past = future = 0
    for j in range(n):
        if isinstance(thief, Layered):
            try:
                layered_decrypt(thief.keys, j, blobs[j]); ok = True
            except Exception:
                ok = False
        elif j <= theft_at:
            ok = can_decrypt(stolen_key, j, blobs[j])
        else:
            ok = can_decrypt(thief.key_for(j, False), j, blobs[j]) or can_decrypt(stolen_key, j, blobs[j])
        if ok:
            past += j <= theft_at
            future += j > theft_at
    first_alarm = next((j for j in range(theft_at, n) if alarms[j]), None)
    return {"strategy": name, "seed": seed, "theft_at": theft_at, "exposed": past + future,
            "exposed_before": past, "exposed_after": future, "rekeys": sender.rekeys,
            "false_alarms": int(alarms[:theft_at + 1].sum()),
            "detect_delay": None if first_alarm is None else first_alarm - theft_at,
            "us_per_message": seconds / n * 1e6, "bytes_per_message": len(blobs[0]),
            "shift": shift}


def layer_cost(n=2000):
    rows, rng = [], np.random.default_rng(0)
    for layers in (1, 2, 4, 8, 16):
        keys = Layered(layers).keys
        start = time.perf_counter()
        for i in range(n):
            blob = layered_encrypt(keys, i, rng.bytes(256))
        rows.append({"layers": layers, "us_per_message": (time.perf_counter() - start) / n * 1e6,
                     "bytes_per_message": len(blob)})
    return rows


def main():
    quick = "--quick" in sys.argv
    n, trials = (1000, 3) if quick else (N_MESSAGES, TRIALS)
    out = OUT / "quick" if quick else OUT
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    for name, factory in STRATEGIES.items():
        for seed in range(trials):
            rows.append(run_trial(name, factory, seed, n))
        print(f"  {name:32s} done")
    stealth = []
    for shift in (0.5, 1.0, 1.5, 2.0, 3.0):
        for seed in range(trials):
            stealth.append(run_trial("AI-triggered (reseed on alarm)", STRATEGIES["AI-triggered (reseed on alarm)"],
                                     seed, n, shift=shift))
    layers = layer_cost(500 if quick else 2000)
    for fname, data in (("results.csv", rows), ("stealth.csv", stealth), ("layers.csv", layers)):
        with open(out / fname, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(data[0]))
            writer.writeheader(); writer.writerows(data)
    json.dump({"messages": n, "trials": trials, "shift": SHIFT, "visible": VISIBLE},
              open(out / "run_info.json", "w"), indent=1)
    print(f"  wrote {out}")


if __name__ == "__main__":
    main()
