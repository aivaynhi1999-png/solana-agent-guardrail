import unittest
from guardrail.base58 import b58decode, b58encode, is_pubkey
from tests.helpers import SYS


class TestBase58(unittest.TestCase):
    def test_system_program_is_32_zero_bytes(self):
        self.assertEqual(b58decode(SYS), b"\x00" * 32)

    def test_known_pubkeys(self):
        for k in ("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", "So11111111111111111111111111111111111111112"):
            self.assertTrue(is_pubkey(k), k)

    def test_roundtrip(self):
        for b in (b"\x00\x01\xff", bytes(range(32)), b"\x00" * 5):
            self.assertEqual(b58decode(b58encode(b)), b)

    def test_rejects_bad(self):
        for bad in ("", "0OIl", "abc", SYS + "1", "not-a-key"):
            self.assertFalse(is_pubkey(bad), bad)


if __name__ == "__main__":
    unittest.main()
