"""Habits the interface should not fall back into."""
import re
import unittest
from pathlib import Path

WEB = Path(__file__).resolve().parent.parent / "web"
BARS = re.compile(r"border-(?:left|right|inline-start|inline-end): *(?:[2-9]|\d\d)px solid|box-shadow: *inset -?(?:[2-9]|\d\d)px 0(?:px)? ")


class InterfaceTests(unittest.TestCase):
    def test_no_bar_down_the_side_of_a_row(self):
        """A tint and a stronger name already show what is selected."""
        found = [f"{path.name}:{number}" for path in sorted(WEB.glob("*.css"))
                 for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1) if BARS.search(line)]
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()
