"""Check the local links and paired screenshots shipped with the guides."""

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
GUIDES = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]


class DocumentationTests(unittest.TestCase):
    def test_downloads_point_to_the_published_release(self):
        version = (ROOT / "VERSION").read_text(encoding="ascii").strip()
        self.assertRegex(version, r"^[0-9]+\.[0-9]+\.[0-9]+$")
        readme = (ROOT / "README.md").read_text()
        guide = (ROOT / "docs/guide.md").read_text()
        # The next desktop build can ship in CI before a release is published.
        self.assertIn(f"Sillage {version}", guide)
        release = re.search(
            r"\[Sillage (\d+\.\d+\.\d+)\]\(https://github.com/salmad3/sillage/releases/tag/v\1\)", readme
        )
        self.assertIsNotNone(release)
        published = release.group(1)
        self.assertLessEqual(tuple(map(int, published.split("."))), tuple(map(int, version.split("."))))
        version = published
        base = f"https://github.com/salmad3/sillage/releases/download/v{version}/"
        for target in ("macos-universal", "windows-x64", "windows-arm64"):
            self.assertIn(base + f"Sillage-{version}-{target}.zip", readme)
        for doc in (readme, guide):
            self.assertIn(base + "SHA256SUMS", doc)
        self.assertIn(f"Sillage {version}", guide)

    def test_local_targets_and_sections(self):
        for doc in GUIDES:
            for link in re.findall(r'(?:\]\(|src(?:set)?=")([^)"]+)', doc.read_text()):
                if "://" in link:
                    continue
                name, _, section = link.partition("#")
                with self.subTest(doc=doc.name, target=link):
                    target = (doc.parent / name).resolve() if name else doc
                    self.assertIn(ROOT, (target, *target.parents))
                    self.assertTrue(target.exists())
                    if section:
                        headings = re.findall(r"^#+ (.+)$", target.read_text(), re.M)
                        anchors = {re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in headings}
                        self.assertIn(section, anchors)

    def test_screenshots_have_both_themes(self):
        linked = set()
        for doc in GUIDES:
            for picture in re.findall(r"<picture>(.*?)</picture>", doc.read_text(), re.S):
                dark, light = re.findall(r'src(?:set)?="([^"]+)"', picture)
                self.assertIn("prefers-color-scheme: dark", picture)
                self.assertTrue(light.endswith("-light.png"))
                self.assertEqual(dark, light.replace("-light.png", "-dark.png"))
                linked.update((doc.parent / name).resolve() for name in (light, dark))
        self.assertTrue(linked)
        self.assertEqual(linked, set((ROOT / "figures").glob("*.png")))
