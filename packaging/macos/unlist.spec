# PyInstaller recipe for unlist.app. Run through build.sh, which sets the environment
# this reads (UNLIST_VERSION, UNLIST_ICON) and signs and packages the result.
import os
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules, copy_metadata

ROOT = Path(SPECPATH).resolve().parents[1]
VERSION = os.environ.get("UNLIST_VERSION", "0.0.0")
ICON = os.environ.get("UNLIST_ICON") or None

# templates, stylesheet, the broker catalog, SQL migrations, request templates
datas = collect_data_files("unlist", excludes=["**/__pycache__/**", "**/*.pyc"])
# the documents the About page shows
datas += [
    (str(ROOT / name), "unlist/legal")
    for name in (
        "PRIVACY.md", "TERMS.md", "SECURITY.md", "CHANGELOG.md", "LICENSE", "CATALOG-SOURCES.md",
    )
]
# Playwright's driver (a Node runtime and its scripts). No browser is bundled: the app
# drives the Chrome or Edge already installed.
datas += collect_data_files("playwright")
for dist in ("mcp", "pydantic", "fastapi", "uvicorn", "httpx", "playwright"):
    datas += copy_metadata(dist)

hiddenimports = (
    collect_submodules("unlist")
    + collect_submodules("uvicorn")
    # mcp.cli is the SDK's own developer command and needs packages unlist does not use
    + collect_submodules("mcp", filter=lambda name: not name.startswith("mcp.cli"))
    + ["multipart", "python_multipart"]
)

a = Analysis(
    [str(Path(SPECPATH) / "entry.py")],
    pathex=[str(ROOT)],
    datas=datas,
    hiddenimports=hiddenimports,
    excludes=["pytest", "ruff", "tkinter", "PyInstaller", "IPython", "matplotlib"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="unlist",
    console=False,
    target_arch=None,  # the architecture of the Python doing the build
    codesign_identity=None,  # build.sh signs the finished bundle
    upx=False,
)
coll = COLLECT(exe, a.binaries, a.datas, name="unlist", upx=False)
app = BUNDLE(
    coll,
    name="unlist.app",
    icon=ICON,
    bundle_identifier="inc.sovereignedge.unlist",
    version=VERSION,
    info_plist={
        "CFBundleName": "unlist",
        "CFBundleDisplayName": "unlist",
        "CFBundleShortVersionString": VERSION,
        "CFBundleVersion": VERSION,
        "NSHumanReadableCopyright": "An Edge Labs product. © 2026 Sovereign Edge Inc. MIT License.",
        "LSMinimumSystemVersion": "12.0",
        "LSApplicationCategoryType": "public.app-category.utilities",
        "NSHighResolutionCapable": True,
        "NSRequiresAquaSystemAppearance": False,
    },
)
