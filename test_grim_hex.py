import unittest

from grim_hex import detect_magic, inspect_bytes


class TestGrimHex(unittest.TestCase):
    def test_magic_and_hexdump(self):
        data = b"SQLite format 3\x00" + bytes(range(64))
        self.assertEqual(detect_magic(data), "SQLite 3 Database")
        rep = inspect_bytes(data, "db.sqlite")
        self.assertEqual(rep["size"], 80)
        self.assertEqual(len(rep["hexdump"]), 5)


if __name__ == "__main__":
    unittest.main()
