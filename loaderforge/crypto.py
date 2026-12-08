"""Chiffer-moduler för loaderforge.

Två chiffer stöds, båda ren stdlib utan externa paket:

- rolling_xor: nyckelupprepad XOR, ``data[i] ^ key[i % len(key)]`` — samma
  grund som det verifierade ``b ^ key``-kontraktet i Xor/loader_test.py,
  generaliserat till flerbyte-nyckel (för 1-byte-nyckel: identiskt).
- rc4: RC4 (KSA + PRGA) på rena bytes.

XOR och RC4 är båda symmetriska — encrypt/decrypt är samma funktion.
C-motsvarigheterna ligger i loaderforge/templates/crypto.c.tmpl och måste
producera identiska bytes.
"""

from typing import Callable, Dict, Optional


def rolling_xor(data: bytes, key: bytes) -> bytes:
    """Rolling XOR: nyckeln upprepas, ``data[i] ^ key[i % len(key)]``."""
    if not key:
        raise ValueError("nyckeln får inte vara tom")
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def rc4(data: bytes, key: bytes) -> bytes:
    """RC4 (KSA följt av PRGA), ren stdlib."""
    if not key:
        raise ValueError("nyckeln får inte vara tom")

    sbox = list(range(256))
    j = 0
    for i in range(256):
        j = (j + sbox[i] + key[i % len(key)]) & 0xFF
        sbox[i], sbox[j] = sbox[j], sbox[i]

    out = bytearray(len(data))
    i = j = 0
    for n, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + sbox[i]) & 0xFF
        sbox[i], sbox[j] = sbox[j], sbox[i]
        out[n] = b ^ sbox[(sbox[i] + sbox[j]) & 0xFF]
    return bytes(out)


CIPHERS: Dict[str, Callable[[bytes, bytes], bytes]] = {
    "xor": rolling_xor,
    "rc4": rc4,
}


def parse_key(flag: Optional[str]) -> Optional[bytes]:
    """Parsar --key-värdet.

    None (flaggan utelämnad) -> None (anroparen slumpar nyckel).
    '0x1F2F3F' -> bytes([0x1F, 0x2F, 0x3F]) (hex bytes).
    'SECRET'   -> b'SECRET' (ASCII/UTF-8-sträng).
    """
    if flag is None:
        return None

    s = flag.strip()
    if s.lower().startswith("0x"):
        hexpart = s[2:].replace(" ", "").replace("_", "")
        if not hexpart or len(hexpart) % 2 != 0:
            raise ValueError("hex-nyckel måste ha jämnt antal hexsiffror (t.ex. 0x1F2F3F)")
        try:
            return bytes.fromhex(hexpart)
        except ValueError as exc:
            raise ValueError(f"ogiltig hex-nyckel: {exc}") from exc

    return s.encode("utf-8")


def encrypt_for(data: bytes, key: bytes, cipher: str) -> bytes:
    """Dispatchar på chiffernamnet ('xor' eller 'rc4')."""
    try:
        fn = CIPHERS[cipher]
    except KeyError:
        raise ValueError(
            f"okänt chiffer: {cipher!r} (giltiga: {', '.join(sorted(CIPHERS))})"
        ) from None
    return fn(data, key)
