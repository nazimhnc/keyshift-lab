"""KeyShift core: real encryption (AES-256-GCM), key ratchets and key-change strategies.

The idea in one line: never let one key live long. Each strategy below decides
when the key changes. A thief who steals the current key state can only read the
messages that key state can still unlock.
"""
import os
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def hkdf(material: bytes, info: bytes, length: int = 32, salt: bytes | None = None) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(material)


def fresh_secret() -> bytes:
    """A new shared secret from an X25519 key exchange between sender and receiver."""
    sender, receiver = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    a = sender.exchange(receiver.public_key())
    b = receiver.exchange(sender.public_key())
    assert a == b
    return a


def thief_guess() -> bytes:
    """A thief never sees fresh secrets, so its best guess is random bytes."""
    return os.urandom(32)


def encrypt(key: bytes, index: int, plaintext: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, index.to_bytes(8, "big"))


def decrypt(key: bytes, index: int, blob: bytes) -> bytes:
    return AESGCM(key).decrypt(blob[:12], blob[12:], index.to_bytes(8, "big"))


def can_decrypt(key: bytes, index: int, blob: bytes) -> bool:
    try:
        decrypt(key, index, blob)
        return True
    except InvalidTag:
        return False


class Strategy:
    """Base class. key_for(i, alarm) returns the key for message i and moves the state on."""
    name = "base"

    def __init__(self):
        self.secret_fn = fresh_secret
        self.rekeys = 0

    def key_for(self, index: int, alarm: bool) -> bytes:
        raise NotImplementedError


class StaticKey(Strategy):
    """One key for everything: the normal locked door."""
    name = "Static key"

    def __init__(self):
        super().__init__()
        self.key = hkdf(self.secret_fn(), b"static")

    def key_for(self, index, alarm):
        return self.key


class TimedRotation(Strategy):
    """A brand-new key every `period` messages (like a cryptoperiod policy)."""
    name = "Timed rotation"

    def __init__(self, period: int = 500):
        super().__init__()
        self.period = period
        self.key = hkdf(self.secret_fn(), b"epoch")

    def key_for(self, index, alarm):
        if index and index % self.period == 0:
            self.key = hkdf(self.secret_fn(), b"epoch")
            self.rekeys += 1
        return self.key


class HashRatchet(Strategy):
    """A new key for every message, each made from the last one by a one-way step."""
    name = "Per-message ratchet"

    def __init__(self):
        super().__init__()
        self.chain = hkdf(self.secret_fn(), b"chain")

    def step(self):
        out = hkdf(self.chain, b"ratchet", length=64)
        message_key, self.chain = out[:32], out[32:]
        return message_key

    def key_for(self, index, alarm):
        return self.step()


class ReseedRatchet(HashRatchet):
    """Per-message ratchet plus a fresh key exchange every `period` messages."""
    name = "Ratchet + reseed"

    def __init__(self, period: int = 100):
        super().__init__()
        self.period = period

    def reseed(self):
        self.chain = hkdf(self.secret_fn(), b"reseed", salt=self.chain)
        self.rekeys += 1

    def key_for(self, index, alarm):
        if index and index % self.period == 0:
            self.reseed()
        return self.step()


class AdaptiveAI(ReseedRatchet):
    """Per-message ratchet, a slow routine reseed, and an instant reseed when the AI raises an alarm."""
    name = "AI-triggered"

    def __init__(self, period: int = 500):
        super().__init__(period)

    def key_for(self, index, alarm):
        if alarm or (index and index % self.period == 0):
            self.reseed()
        return self.step()


class Layered(Strategy):
    """`layers` keys stacked on top of each other: encryption over encryption."""
    name = "Layered"

    def __init__(self, layers: int = 4):
        super().__init__()
        self.keys = [hkdf(self.secret_fn(), b"layer") for _ in range(layers)]

    def key_for(self, index, alarm):
        return self.keys[0]


def layered_encrypt(keys, index, plaintext):
    blob = plaintext
    for key in keys:
        blob = encrypt(key, index, blob)
    return blob


def layered_decrypt(keys, index, blob):
    for key in reversed(keys):
        blob = decrypt(key, index, blob)
    return blob
