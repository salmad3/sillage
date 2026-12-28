"""Check the local links and paired screenshots shipped with the guides."""

import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scope.components import desktop_title
from scripts import precision

REPO = "https://github.com/salmad3/sillage"
WINDOWS = ROOT / "packages/windows/workbench.md"
GUIDES = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]


class DocumentationTests(unittest.TestCase):
    def test_guide_matches_both_browser_extensions(self):
        guide = (ROOT / "docs/guide.md").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as directory:
            built = precision.build(Path(directory))
            for name, folder in (("Site Inspector", precision.BASE), ("Precision", built)):
                manifest = json.loads((folder / "manifest.json").read_bytes())
                self.assertIn(manifest["version"], re.findall(rf"{name} (\d+(?:\.\d+)+)", guide))

    def test_downloads_point_to_the_published_release(self):
        version = (ROOT / "VERSION").read_text(encoding="ascii").strip()
        title = desktop_title(version)
        release = title if title != "Sillage" else f"Sillage {version}"
        readme = (ROOT / "README.md").read_text()
        guide = (ROOT / "docs/guide.md").read_text()
        self.assertEqual(readme.splitlines()[0], f"# {title}")
        self.assertIn(f"[{release}]({REPO}/releases/tag/v{version})", readme)
        for doc in (guide, (ROOT / "docs/mcp.md").read_text(), WINDOWS.read_text()):
            self.assertIn(release, doc)
        assets = [f"Sillage-{version}-{target}.zip"
                  for target in ("macos-universal", "windows-x64", "windows-arm64")]
        base = f"{REPO}/releases/download/v{version}/"
        links = re.findall(rf"\]\(({re.escape(REPO)}/releases/download/[^)]+)\)", readme)
        self.assertCountEqual(links, [base + name for name in [*assets, "SHA256SUMS"]])
        self.assertIn(f"[SHA256SUMS]({base}SHA256SUMS)", guide)
        self.assertCountEqual(re.findall(r"Sillage-[^\s/]+\.zip", guide), assets)

    def test_windows_package_links_to_the_matching_source(self):
        version = (ROOT / "VERSION").read_text(encoding="ascii").strip()
        base = f"{REPO}/blob/v{version}/"
        for link in re.findall(r"\]\(([^)]+)\)", WINDOWS.read_text()):
            with self.subTest(link=link):
                # The ZIP contains this page without the rest of the repository.
                self.assertTrue(link.startswith("https://"))
                if link.startswith(REPO + "/"):
                    self.assertTrue(link.startswith(base))
                    self.assertTrue((ROOT / link[len(base):].split("#")[0]).is_file())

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
