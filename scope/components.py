"""Version and file contracts shared by the desktop builds and native hosts."""

import re


def numeric_version(release):
    """Apple and Windows file versions have no prerelease field."""
    if not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}(?:-beta\.[1-9][0-9]*)?", release):
        raise ValueError("Invalid Sillage version.")
    return release.partition("-")[0]


def desktop_title(release):
    if numeric_version(release) == release:
        return "Sillage"
    return "Sillage " + release.replace("-beta.", " Beta ")


SITE_INSPECTOR = (
    "manifest.json", "worker.js", "status.html", "status.js", "status.css",
    "icon16.png", "icon32.png", "icon64.png", "icon128.png",
    "regular.ttf", "sans.ttf", "OFL.txt",
)
