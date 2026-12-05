# PyInstaller: genera el binario único del motor que Tauri lanza como sidecar.
#   pyinstaller --clean --noconfirm forensic_engine.spec
# Usa scripts/build_sidecar.py para compilar y copiarlo con el sufijo de plataforma.
from PyInstaller.utils.hooks import collect_all, collect_submodules

datas = [("app/product_names.json", "app")]
binaries = []
hiddenimports = collect_submodules("app") + collect_submodules("uvicorn")

for pkg in ("pymobiledevice3", "mvt", "developer_disk_image", "pytun_pmd3", "ipsw_parser", "reportlab"):
    try:
        d, b, h = collect_all(pkg)
        datas += d
        binaries += b
        hiddenimports += h
    except Exception:
        pass

a = Analysis(
    ["main.py"],
    pathex=["."],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    excludes=["tkinter", "matplotlib", "IPython"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="forensic-engine",
    console=True,  # el sidecar necesita stdout/stdin; Tauri no muestra consola
    upx=False,
    strip=False,
)
