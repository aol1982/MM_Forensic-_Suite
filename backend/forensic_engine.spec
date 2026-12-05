# PyInstaller: genera el binario único del motor que Tauri lanza como sidecar.
#   pyinstaller --clean --noconfirm forensic_engine.spec
# Usa scripts/build_sidecar.py para compilar y copiarlo con el sufijo de plataforma.
from PyInstaller.utils.hooks import collect_all, collect_submodules, copy_metadata

datas = [("app/product_names.json", "app")]
binaries = []
hiddenimports = collect_submodules("app") + collect_submodules("uvicorn")

for pkg in ("pymobiledevice3", "mvt", "developer_disk_image", "pytun_pmd3", "ipsw_parser", "pyimg4", "reportlab", "certifi", "tldextract"):
    try:
        d, b, h = collect_all(pkg)
        datas += d
        binaries += b
        hiddenimports += h
    except Exception:
        pass

# Varias dependencias consultan sus metadatos (importlib.metadata) al arrancar;
# sin ellos el binario falla con «No package metadata was found for ...».
for pkg in ("pymobiledevice3", "mvt", "pyimg4", "ipsw_parser", "developer_disk_image"):
    try:
        datas += copy_metadata(pkg, recursive=True)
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
