# PyInstaller: genera el binario único del motor de MM Forensic Suite que Tauri lanza como sidecar.
#   pyinstaller --clean --noconfirm forensic_engine.spec
# Usa scripts/build_sidecar.py para compilar y copiarlo con el sufijo de plataforma.
import sys

from PyInstaller.utils.hooks import collect_all, collect_data_files, collect_submodules, copy_metadata

datas = [
    ("app/product_names.json", "app"),
    ("plantillas/Plantilla_Dictamen.docx", "plantillas"),
]
binaries = []
hiddenimports = collect_submodules("app") + collect_submodules("uvicorn") + collect_submodules("forense")
hiddenimports += ["matplotlib.backends.backend_agg"]

# Módulo forense (antes ForenseApple): plantillas y archivos del visor.
datas += collect_data_files("forense", include_py_files=False)

PAQUETES = (
    # comunicación con el equipo y MVT (iOS Info Extrac)
    "pymobiledevice3", "mvt", "developer_disk_image", "pytun_pmd3", "ipsw_parser", "pyimg4", "reportlab",
    "certifi", "tldextract",
    # módulo forense
    "iphone_backup_decrypt", "flask", "werkzeug", "jinja2", "docx", "pypdf", "PIL", "pillow_heif",
    # kit sysdiagnose del CERT-UE y sus dependencias
    # (pandas, numpy y matplotlib se resuelven con sus propios hooks: collect_all arrastra
    # pruebas y backends gráficos y deja colgado el análisis de DLL en Windows)
    "sysdiagnose", "yara", "nska_deserialize", "gpxpy", "tabulate", "docopt",
    "dateutil", "orjsonl", "sigma", "pythonjsonlogger", "graphviz", "argcomplete", "magic", "pyparsing",
)
# python-magic se queda en un bucle al importarse en Windows (no hay libmagic): no se incluye allí;
# main.py registra un sustituto para el kit del CERT-UE.
if sys.platform == "win32":
    PAQUETES = tuple(p for p in PAQUETES if p != "magic")

for pkg in PAQUETES:
    try:
        d, b, h = collect_all(pkg)
        datas += d
        binaries += b
        hiddenimports += h
    except Exception:
        pass

# El kit del CERT-UE carga sus analizadores desde archivos .py en disco: se incluyen como datos.
try:
    datas += collect_data_files("sysdiagnose", include_py_files=True)
except Exception:
    pass

# Varias dependencias consultan sus metadatos (importlib.metadata) al arrancar;
# sin ellos el binario falla con «No package metadata was found for ...».
for pkg in ("pymobiledevice3", "mvt", "pyimg4", "ipsw_parser", "developer_disk_image", "sysdiagnose",
            "iphone_backup_decrypt", "python-docx", "flask", "pysigma"):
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
    # Nada de esto lo usa la suite: PyAV solo sirve al VNC de pymobiledevice3, y los backends
    # gráficos de matplotlib no hacen falta (el kit del CERT-UE dibuja con Agg).
    excludes=["tkinter", "_tkinter", "IPython", "jupyter_client", "ipykernel", "notebook", "traitlets",
              "PyQt5", "PyQt6", "PySide2", "PySide6", "gi", "av", "pytest", "_pytest",
              "matplotlib.backends.backend_qtagg", "matplotlib.backends.backend_qtcairo",
              "matplotlib.backends.backend_tkagg", "matplotlib.backends.backend_gtk3agg",
              "matplotlib.backends.backend_gtk4agg", "matplotlib.backends.backend_wxagg",
              "pandas.tests", "numpy.tests"] + (["magic"] if sys.platform == "win32" else []),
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
