# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller build configuration for AllamSec."""

from pathlib import Path

from PyInstaller.utils.hooks import (
    collect_submodules,
    collect_data_files,
    collect_dynamic_libs,
)


project_root = Path(SPECPATH).resolve()

icon_path = (
    project_root
    / "packaging"
    / "windows"
    / "AllamSec.ico"
)

if not icon_path.is_file():
    raise FileNotFoundError(
        f"Application icon missing: {icon_path}"
    )


datas = [
    (
        str(project_root / "dashboard" / "templates"),
        "dashboard/templates",
    ),
    (
        str(project_root / "dashboard" / "static"),
        "dashboard/static",
    ),
    (
        str(project_root / "config.json"),
        ".",
    ),
    (
        str(icon_path),
        "assets",
    ),
    (
        str(project_root / "LICENSE"),
        "licenses",
    ),
    (
        str(project_root / "THIRD_PARTY_NOTICES.txt"),
        "licenses",
    ),
]

datas += collect_data_files("webview")


binaries = collect_dynamic_libs("webview")


hiddenimports = (
    collect_submodules("dashboard")
    + collect_submodules("app")
    + collect_submodules("database")
    + collect_submodules("detection")
    + collect_submodules("defusedxml")
    + [
        "webview",
        "webview.platforms.winforms",
        "webview.platforms.edgechromium",
        "clr",
        "pythonnet",
    ]
)


a = Analysis(
    [str(project_root / "start_allamsec.py")],
    pathex=[str(project_root)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)


pyz = PYZ(a.pure)


exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="AllamSec",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    icon=str(icon_path),
)


coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="AllamSec",
)