"""Seguridad del visor del caso y de la reconstrucción de la copia de seguridad.

El visor sirve en 127.0.0.1 todo el contenido del caso (mensajes, fotos, hallazgos).
Estas pruebas fijan que solo lo pueda usar quien lo abrió desde la suite.
"""
import plistlib
import sqlite3
from pathlib import Path

import pytest

from forense import backup, db
from forense.visor.app import crear_app

TOKEN = "token-de-prueba"


@pytest.fixture()
def casos(tmp_path):
    caso = tmp_path / "Caso1"
    vecino = tmp_path / "Caso10"  # carpeta hermana cuyo nombre empieza igual
    for carpeta in (caso, vecino):
        carpeta.mkdir()
    (caso / "caso.json").write_text("{}", encoding="utf-8")
    for sub in ("Indicios", "Trabajo", "Resultados"):
        (caso / sub).mkdir()
    (caso / "Indicios" / "foto.txt").write_text("PROPIO", encoding="utf-8")
    (vecino / "secreto.txt").write_text("DATOS DE OTRO CASO", encoding="utf-8")
    return caso


@pytest.fixture()
def cliente(casos):
    return crear_app(casos, token=TOKEN).test_client()


def entrar(cliente, host="localhost"):
    # Como el navegador: la cookie se recibe y se envía siempre al mismo servidor.
    respuesta = cliente.get(f"/?token={TOKEN}", headers={"Host": host})
    assert respuesta.status_code == 302
    return respuesta


# ---------- acceso con token

def test_sin_token_no_se_entrega_nada(cliente):
    assert cliente.get("/archivo/Indicios/foto.txt").status_code == 403


def test_token_incorrecto_no_abre_el_visor(cliente):
    assert cliente.get("/?token=otro").status_code == 403
    assert cliente.get("/archivo/Indicios/foto.txt").status_code == 403


def test_el_token_de_la_url_se_cambia_por_una_cookie_estricta(cliente):
    respuesta = entrar(cliente)
    assert "token=" not in respuesta.headers["Location"]
    cookie = respuesta.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
    assert cliente.get("/archivo/Indicios/foto.txt").data == b"PROPIO"


def test_nombre_de_servidor_ajeno_se_rechaza(cliente):
    entrar(cliente)
    respuesta = cliente.get("/archivo/Indicios/foto.txt", headers={"Host": "atacante.example"})
    assert respuesta.status_code == 400


@pytest.mark.parametrize("host", ["127.0.0.1:5050", "localhost:5050", "[::1]:5050"])
def test_nombres_locales_se_aceptan(cliente, host):
    entrar(cliente, host)
    assert cliente.get("/archivo/Indicios/foto.txt", headers={"Host": host}).status_code == 200


# ---------- rutas fuera del caso

@pytest.mark.parametrize("ruta", ["../Caso10/secreto.txt", "%2e%2e/Caso10/secreto.txt"])
def test_no_entrega_archivos_de_una_carpeta_hermana(cliente, ruta):
    entrar(cliente)
    respuesta = cliente.get(f"/archivo/{ruta}")
    assert respuesta.status_code == 404
    assert b"OTRO CASO" not in respuesta.data


# ---------- marcadores del perito

def marcadores(caso):
    con = db.abrir(caso / "Resultados" / "caso.db")
    try:
        return [tuple(f) for f in con.execute("SELECT artefacto_id, etiqueta FROM marcadores")]
    finally:
        con.close()


def test_marcar_desde_otro_sitio_no_cambia_los_hallazgos(cliente, casos):
    entrar(cliente)
    respuesta = cliente.post("/marcar", data='{"id": 1, "etiqueta": "falso"}',
                             headers={"Content-Type": "text/plain"})
    assert respuesta.status_code == 415
    respuesta = cliente.post("/marcar", json={"id": 1, "etiqueta": "falso"},
                             headers={"Origin": "https://pagina-ajena.example"})
    assert respuesta.status_code == 403
    assert marcadores(casos) == []


def test_marcar_desde_el_visor_funciona(cliente, casos):
    entrar(cliente, "127.0.0.1:5050")
    respuesta = cliente.post("/marcar", json={"id": 7, "etiqueta": "Hallazgo"},
                             headers={"Host": "127.0.0.1:5050", "Origin": "http://127.0.0.1:5050"})
    assert respuesta.status_code == 200
    assert marcadores(casos) == [(7, "Hallazgo")]


# ---------- reconstrucción de la copia

def copia_sin_cifrar(carpeta: Path, archivos):
    carpeta.mkdir()
    (carpeta / "Manifest.plist").write_bytes(plistlib.dumps({"IsEncrypted": False}))
    con = sqlite3.connect(carpeta / "Manifest.db")
    con.execute("CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)")
    for file_id, dominio, ruta, contenido in archivos:
        (carpeta / file_id[:2]).mkdir(exist_ok=True)
        (carpeta / file_id[:2] / file_id).write_bytes(contenido)
        con.execute("INSERT INTO Files VALUES (?,?,?,1,NULL)", (file_id, dominio, ruta))
    con.commit()
    con.close()


def test_reconstruir_no_escribe_fuera_de_fs(tmp_path):
    origen = tmp_path / "copia"
    copia_sin_cifrar(origen, [
        ("aa11", "HomeDomain", "Library/normal.txt", b"ok"),
        ("bb22", "..", "fs_ajeno/escapado.txt", b"malicioso"),
    ])
    destino = tmp_path / "trabajo"
    fs, _info, _total = backup.reconstruir(origen, destino)
    assert (fs / "HomeDomain" / "Library" / "normal.txt").read_bytes() == b"ok"
    assert not (destino / "fs_ajeno").exists()
