# -*- mode: python ; coding: utf-8 -*-


a = Analysis(
    ['memforensics_engine.py'],
    pathex=[],
    binaries=[],
    datas=[],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    # 'u' = unbuffered stdio. The desktop app reads engine output through a
    # pipe; without this the frozen interpreter block-buffers and progress
    # lines only appear when the stage exits, making long stages look hung.
    [('u', None, 'OPTION')],
    name='memforensics_engine',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
