"""Minimal Base58 (Bitcoin alphabet) codec used for Solana public keys. Stdlib only."""
ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_INDEX = {c: i for i, c in enumerate(ALPHABET)}


def b58decode(s: str) -> bytes:
    if not isinstance(s, str) or not s:
        raise ValueError("empty base58 string")
    n = 0
    for ch in s:
        if ch not in _INDEX:
            raise ValueError("invalid base58 character %r" % ch)
        n = n * 58 + _INDEX[ch]
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + raw


def b58encode(b: bytes) -> str:
    n = int.from_bytes(b, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = ALPHABET[r] + out
    pad = len(b) - len(b.lstrip(b"\x00"))
    return "1" * pad + out


def is_pubkey(s: str) -> bool:
    """True if s decodes to exactly 32 bytes (a syntactically valid Solana public key)."""
    try:
        return len(b58decode(s)) == 32
    except ValueError:
        return False
