import copy
import pytest
from cryptography.exceptions import InvalidTag
from keyshift.core import (AdaptiveAI, HashRatchet, Layered, ReseedRatchet, StaticKey, TimedRotation,
                           can_decrypt, decrypt, encrypt, layered_decrypt, layered_encrypt, thief_guess)
from keyshift.experiment import run_trial


def test_round_trip():
    s = StaticKey()
    k = s.key_for(0, False)
    assert decrypt(k, 0, encrypt(k, 0, b"hello")) == b"hello"


def test_tampering_is_detected():
    k = StaticKey().key_for(0, False)
    blob = bytearray(encrypt(k, 0, b"hello"))
    blob[-1] ^= 1
    with pytest.raises(InvalidTag):
        decrypt(k, 0, bytes(blob))


def test_message_number_is_bound():
    k = StaticKey().key_for(0, False)
    assert not can_decrypt(k, 1, encrypt(k, 0, b"hello"))      # a message cannot be replayed as another


def test_ratchet_gives_every_message_a_new_key():
    r = HashRatchet()
    keys = [r.key_for(i, False) for i in range(50)]
    assert len(set(keys)) == 50


def test_receiver_in_sync_can_read_everything():
    secrets = []
    sender = ReseedRatchet(10)
    real = sender.secret_fn
    sender.secret_fn = lambda: secrets.append(real()) or secrets[-1]
    receiver = copy.copy(sender)
    replay = iter([])
    blobs = [encrypt(sender.key_for(i, False), i, b"m%d" % i) for i in range(35)]
    replay = iter(secrets)
    receiver.secret_fn = lambda: next(replay)
    assert all(decrypt(receiver.key_for(i, False), i, b) == b"m%d" % i for i, b in enumerate(blobs))


def test_thief_with_ratchet_cannot_read_the_past():
    r = HashRatchet()
    blobs = [encrypt(r.key_for(i, False), i, b"x") for i in range(10)]
    stolen = r.key_for(10, False)
    assert not any(can_decrypt(stolen, i, b) for i, b in enumerate(blobs))


def test_reseed_locks_the_thief_out():
    r = ReseedRatchet(5)
    for i in range(3):
        r.key_for(i, False)
    thief = copy.copy(r); thief.secret_fn = thief_guess
    # before the reseed at message 5 the thief keeps up, after it the thief is locked out
    for i in range(3, 10):
        real, guess = r.key_for(i, False), thief.key_for(i, False)
        assert (real == guess) == (i < 5)


def test_alarm_triggers_an_instant_reseed():
    a = AdaptiveAI(1000)
    a.key_for(0, False)
    thief = copy.copy(a); thief.secret_fn = thief_guess
    assert a.key_for(1, True) != thief.key_for(1, False)
    assert a.rekeys == 1


def test_timed_rotation_changes_key_on_schedule():
    t = TimedRotation(4)
    keys = [t.key_for(i, False) for i in range(9)]
    assert keys[0] == keys[3] and keys[3] != keys[4] and keys[4] == keys[7] != keys[8]


def test_layers_round_trip_and_grow():
    keys = Layered(3).keys
    blob = layered_encrypt(keys, 7, b"secret")
    assert layered_decrypt(keys, 7, blob) == b"secret"
    assert len(blob) == len(b"secret") + 3 * 28                   # each layer adds a nonce and a tag


@pytest.mark.parametrize("name,factory,limit", [
    ("static", StaticKey, None), ("reseed", lambda: ReseedRatchet(50), 50)])
def test_trial_counts_real_exposure(name, factory, limit):
    row = run_trial(name, factory, seed=1, n=400)
    if limit is None:
        assert row["exposed"] == 400                               # one key: the thief reads everything
    else:
        assert 1 <= row["exposed"] <= limit and row["exposed_before"] == 1
