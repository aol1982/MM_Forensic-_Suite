# ForenseApple — Copyright © 2026 Ing. Octavio Alfredo Montes Molina. Todos los derechos reservados.
# Uso privativo y exclusivo del titular. Prohibida su copia, modificación o distribución sin autorización escrita. Ver LICENCIA.txt.
"""Recuperación de registros borrados en bases SQLite.

Cuando una app borra un mensaje, SQLite no limpia de inmediato el espacio: el texto puede
quedar en páginas libres (freelist) o en el archivo -wal. Aquí se extraen los fragmentos de
texto de esas zonas y se descartan los que coinciden con registros vigentes. Lo que queda son
FRAGMENTOS candidatos: el perito debe validarlos antes de usarlos en un dictamen.
"""

import re
import struct
from pathlib import Path

PATRON = re.compile(rb"(?:[\x20-\x7e]|[\xc2-\xf4][\x80-\xbf]{1,3}|\n){8,}")
RUIDO = re.compile(r"^(CREATE |INSERT |INTEGER|TEXT |PRIMARY|UNIQUE|sqlite_|[0-9A-F\-]{20,}$|[A-Za-z0-9+/=]{30,}$|"
                   r"[a-z]+\.[a-z]+\.[a-z.]+$|bplist|NSKeyed|\$objects|streamtyped)")


def _paginas_libres(datos):
    if len(datos) < 100 or not datos.startswith(b"SQLite format 3\x00"):
        return []
    ps = struct.unpack(">H", datos[16:18])[0]
    ps = 65536 if ps == 1 else ps
    tronco = struct.unpack(">I", datos[32:36])[0]
    paginas, visitados = [], set()
    while tronco and tronco not in visitados:
        visitados.add(tronco)
        off = (tronco - 1) * ps
        pag = datos[off:off + ps]
        if len(pag) < 8:
            break
        sig, n = struct.unpack(">II", pag[:8])
        paginas.append(tronco)
        for i in range(min(n, (ps - 8) // 4)):
            paginas.append(struct.unpack(">I", pag[8 + 4 * i:12 + 4 * i])[0])
        tronco = sig
    return [datos[(p - 1) * ps:p * ps] for p in paginas if p]


def _espacio_no_asignado(datos):
    """Bloques libres (freeblocks) y espacio sin asignar DENTRO de páginas vigentes.
    Es donde suele quedar un registro borrado cuando su página sigue en uso, que es lo más común."""
    if len(datos) < 100 or not datos.startswith(b"SQLite format 3\x00"):
        return []
    ps = struct.unpack(">H", datos[16:18])[0]
    ps = 65536 if ps == 1 else ps
    zonas = []
    for n in range(len(datos) // ps):
        pag = datos[n * ps:(n + 1) * ps]
        h = 100 if n == 0 else 0
        if len(pag) < h + 8 or pag[h] not in (0x0D, 0x0A):
            continue
        try:
            fb, ncel, ini = struct.unpack(">HHH", pag[h + 1:h + 7])
            ini = 65536 if ini == 0 else ini
            fin_ptr = h + 8 + 2 * ncel
            if fin_ptr < ini <= ps and ini - fin_ptr > 8:
                zonas.append(("sin asignar", pag[fin_ptr:ini]))
            vistos = set()
            while fb and fb not in vistos and fb + 4 <= ps:
                vistos.add(fb)
                sig, tam = struct.unpack(">HH", pag[fb:fb + 4])
                if tam > 4:
                    zonas.append(("libre", pag[fb:fb + tam]))
                fb = sig
        except struct.error:
            continue
    return zonas


def _textos_tipos(region, tipos, ini):
    textos, pos = [], ini
    for t in tipos:
        if t >= 13 and t % 2:
            ln = (t - 13) // 2
            try:
                s = region[pos:pos + ln].decode("utf-8")
            except UnicodeDecodeError:
                return None
            if any(ord(ch) < 9 for ch in s):
                return None
            textos.append(s)
            pos += ln
        elif t >= 12:
            pos += (t - 12) // 2
        elif t in (10, 11):
            return None
        else:
            pos += TAM.get(t, 0)
    return textos


def _registro_borrado(region):
    """Reconstruye un registro borrado que ocupa un bloque libre. Los 4 primeros bytes del bloque los
    sobrescribe SQLite (puntero y tamaño), pero los tipos de columna y los datos siguen intactos; se acepta
    la lectura solo si los tamaños declarados encajan EXACTAMENTE con el tamaño del bloque."""
    mejor = None
    for k in range(2, 8):              # dónde empiezan los tipos de columna
        tipos, j = [], k
        for _ in range(64):
            try:
                t, j = _vint(region, j)
            except IndexError:
                break
            if t in (10, 11) or t > 2 * len(region) + 13:
                break
            tipos.append(t)
            total = sum(((x - 13) // 2 if x >= 13 and x % 2 else (x - 12) // 2 if x >= 12 else TAM.get(x, 0))
                        for x in tipos)
            if j + total == len(region) and len(tipos) >= 2:
                txt = _textos_tipos(region, tipos, j)
                if txt is not None:
                    puntos = sum(len(x) for x in txt)
                    if puntos and (mejor is None or puntos > mejor[0]):
                        mejor = (puntos, txt)
            if j + total > len(region):
                break
    return mejor[1] if mejor else None


def _celdas_intactas(region):
    """Busca celdas completas (no sobrescritas) en el espacio sin asignar de una página: cuando se borra la
    primera celda del área de contenido, SQLite solo corre el inicio del área y la celda queda entera.
    Una celda se acepta si su longitud declarada coincide exactamente con su cabecera y sus datos."""
    hallados, p, n = [], 0, len(region)
    while p < n - 4:
        if region[p] == 0:
            p += 1
            continue
        try:
            L, i = _vint(region, p)
            _, i = _vint(region, i)
            hl, j = _vint(region, i)
            if not (2 <= hl <= 200) or L < hl or i + L > n:
                raise IndexError
            fin_h, tipos = i + hl, []
            while j < fin_h:
                t, j = _vint(region, j)
                tipos.append(t)
            if j != fin_h or not tipos:
                raise IndexError
            total = sum(((x - 13) // 2 if x >= 13 and x % 2 else (x - 12) // 2 if x >= 12 else TAM.get(x, 0))
                        for x in tipos)
            if hl + total != L:
                raise IndexError
            txt = _textos_tipos(region, tipos, fin_h)
            if txt is None:
                raise IndexError
            hallados += txt
            p = i + L
        except IndexError:
            p += 1
    return hallados


def _paginas_wal(ruta):
    p = Path(str(ruta) + "-wal")
    if not p.exists():
        return []
    d = p.read_bytes()
    if len(d) < 32:
        return []
    ps = struct.unpack(">I", d[8:12])[0]
    marcos, i = [], 32
    while i + 24 + ps <= len(d):
        marcos.append(d[i + 24:i + 24 + ps])
        i += 24 + ps
    return marcos


def _vint(b, i):
    v = 0
    for k in range(9):
        if i >= len(b):
            raise IndexError
        c = b[i]
        i += 1
        if k == 8:
            return (v << 8) | c, i
        v = (v << 7) | (c & 0x7F)
        if not c & 0x80:
            return v, i
    return v, i


TAM = {0: 0, 1: 1, 2: 2, 3: 3, 4: 4, 5: 6, 6: 8, 7: 8, 8: 0, 9: 0}


def _registros_hoja(pag):
    """Textos de las celdas de una página hoja de tabla (0x0D) que conserva su estructura.
    Devuelve None si la página no tiene esa forma."""
    if len(pag) < 8 or pag[0] != 0x0D:
        return None
    n = struct.unpack(">H", pag[3:5])[0]
    if n == 0 or 8 + 2 * n > len(pag):
        return None
    textos = []
    for k in range(n):
        try:
            off = struct.unpack(">H", pag[8 + 2 * k:10 + 2 * k])[0]
            if off < 8 or off >= len(pag):
                continue
            _, i = _vint(pag, off)       # longitud del contenido
            _, i = _vint(pag, i)         # rowid
            hl, j = _vint(pag, i)
            fin_h, tipos = i + hl, []
            while j < fin_h:
                t, j = _vint(pag, j)
                tipos.append(t)
            pos = fin_h
            for t in tipos:
                if t >= 13 and t % 2:
                    ln = (t - 13) // 2
                    textos.append(pag[pos:pos + ln].decode("utf-8", errors="ignore"))
                    pos += ln
                elif t >= 12:
                    pos += (t - 12) // 2
                else:
                    pos += TAM.get(t, 0)
        except (IndexError, struct.error):
            continue
    return textos


def _cadenas(bloques):
    """Devuelve (texto, método): primero los registros leídos con su estructura; luego el texto
    tallado (carving) de páginas sin estructura, descartando lo que ya salió como registro."""
    regs_out, tallado = [], []
    for b in bloques:
        regs = _registros_hoja(b)
        if regs is None:
            regs = _celdas_intactas(b) or None
        if regs is not None:
            regs_out += [s.strip() for s in regs if len(s.strip()) >= 4 and re.search(r"[A-Za-zÁÉÍÓÚáéíóúñÑ]{2}", s)
                         and not RUIDO.match(s.strip())]
            continue
        for m in PATRON.finditer(b):
            s = m.group().decode("utf-8", errors="ignore").strip()
            if len(s) >= 8 and re.search(r"[A-Za-zÁÉÍÓÚáéíóúñÑ]{3}", s) and not RUIDO.match(s):
                tallado.append(s)
    conocidos = set(regs_out)
    largos = [x for x in conocidos if len(x) >= 8]
    tallado = [s for s in tallado if s not in conocidos and not any(x in s for x in largos)]
    return [(s, "registro") for s in regs_out] + [(s, "tallado") for s in tallado]


def analizar(ctx):
    n = 0
    for ruta, fid, tablas_txt in ctx.bases:
        ruta = Path(ruta)
        try:
            datos = ruta.read_bytes()
        except OSError:
            continue
        libres = _paginas_libres(datos)
        internos = _espacio_no_asignado(datos)
        wal = _paginas_wal(ruta)
        if not libres and not wal and not internos:
            continue
        vigentes = set()
        try:
            con = ctx.sqlite(ruta)
            for (t,) in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
                try:
                    for fila in con.execute(f'SELECT * FROM "{t}"'):
                        vigentes.update(v.strip() for v in fila if isinstance(v, str))
                except Exception:
                    continue
            con.close()
        except Exception:
            pass
        texto_vigente = "\n".join(x for x in vigentes if len(x) >= 8)
        vistos = set()
        reconstruidos, tallar = [], []
        for tipo_zona, region in internos:
            txt = _registro_borrado(region) if tipo_zona == "libre" else None
            if not txt:
                txt = _celdas_intactas(region) or None
            if txt is not None:
                reconstruidos += [(s.strip(), "registro reconstruido") for s in txt
                                  if len(s.strip()) >= 4 and re.search(r"[A-Za-zÁÉÍÓÚáéíóúñÑ]{2}", s)]
            else:
                tallar.append(region[4:] if tipo_zona == "libre" else region)
        conocidos = [s for s, _ in reconstruidos if len(s) >= 8]
        tallado_int = [(s, m) for s, m in _cadenas(tallar) if not any(x in s for x in conocidos)]
        for origen, items in (("página libre", _cadenas(libres)), ("bloque libre", reconstruidos + tallado_int),
                              ("WAL", _cadenas(wal))):
            for s, metodo in items:
                if s in vistos or s in vigentes or (len(s) >= 8 and s in texto_vigente):
                    continue
                vistos.add(s)
                ctx.w.add(categoria="recuperado", subtipo=f"{ruta.name} · {origen} · {metodo}", titulo=ruta.name,
                          contenido=s, fuente_id=fid, registro=f"{origen} ({metodo})", eliminado=1,
                          extra={"base": ruta.name, "zona": origen, "metodo": metodo,
                                 "advertencia": "Fragmento candidato; validar antes de usarlo en el dictamen"})
                n += 1
    return n
