# ForenseApple — Copyright © 2026 Ing. Octavio Alfredo Montes Molina. Todos los derechos reservados.
# Uso privativo y exclusivo del titular. Prohibida su copia, modificación o distribución sin autorización escrita. Ver LICENCIA.txt.
"""Genera una copia de seguridad de iPhone SIMULADA (sin cifrar) con las bases de datos reales de iOS
y datos ficticios, para probar ForenseApple sin un equipo conectado.

    python3 pruebas/crear_copia_simulada.py /ruta/salida
"""

import gzip
import hashlib
import plistlib
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

COCOA = 978307200
UDID = "00008110-001A2B3C4D5E801E"


def c(fecha):  # 'YYYY-mm-dd HH:MM' en UTC-6 -> segundos Cocoa
    t = datetime.strptime(fecha, "%Y-%m-%d %H:%M").replace(tzinfo=timezone.utc).timestamp() + 6 * 3600
    return t - COCOA


def nb(fecha):
    return int(c(fecha) * 1e9)


def sms(p):
    con = sqlite3.connect(p)
    con.executescript("""
    CREATE TABLE handle(ROWID INTEGER PRIMARY KEY, id TEXT, service TEXT);
    CREATE TABLE chat(ROWID INTEGER PRIMARY KEY, chat_identifier TEXT, display_name TEXT, service_name TEXT);
    CREATE TABLE message(ROWID INTEGER PRIMARY KEY, guid TEXT, text TEXT, attributedBody BLOB, handle_id INTEGER,
        service TEXT, date INTEGER, date_read INTEGER, date_delivered INTEGER, date_edited INTEGER, date_retracted INTEGER,
        is_from_me INTEGER, is_read INTEGER, cache_has_attachments INTEGER);
    CREATE TABLE chat_message_join(chat_id INTEGER, message_id INTEGER, message_date INTEGER);
    CREATE TABLE attachment(ROWID INTEGER PRIMARY KEY, guid TEXT, filename TEXT, mime_type TEXT, transfer_name TEXT, total_bytes INTEGER);
    CREATE TABLE message_attachment_join(message_id INTEGER, attachment_id INTEGER);
    CREATE TABLE chat_recoverable_message_join(chat_id INTEGER, message_id INTEGER, delete_date INTEGER);
    CREATE TABLE basura(id INTEGER PRIMARY KEY, t TEXT);
    """)
    con.execute("INSERT INTO handle VALUES(1,'+50499887766','iMessage'),(2,'+50433221100','SMS')")
    con.execute("INSERT INTO chat VALUES(1,'+50499887766','Carlos (técnico)','iMessage'),(2,'+50433221100',NULL,'SMS')")
    tx = "Ya instalé la app en el teléfono de ella.".encode()
    attr = (b"\x04\x0bstreamtyped\x81\xe8\x03\x84\x01@\x84\x84\x84\x12NSAttributedString\x00\x84\x84\x08NSObject\x00"
            b"\x85\x92\x84\x84\x84\x08NSString\x01\x94\x84\x01+" + bytes([len(tx)]) + tx + b"\x86\x84\x02iI\x01")
    msgs = [
        (1, "Buenas, ¿puede revisar el router mañana?", None, 1, "iMessage", "2026-11-02 09:15", 0),
        (2, "Sí, paso a las 10. Llevo el equipo para las cámaras.", None, 1, "iMessage", "2026-11-02 09:20", 1),
        (3, None, attr, 1, "iMessage", "2026-11-03 18:42", 1),
        (4, "¿Le diste acceso remoto a la cámara del portón?", None, 1, "iMessage", "2026-11-03 18:45", 0),
        (5, "Le dejé la cuenta de Hik-Connect compartida con mi correo.", None, 1, "iMessage", "2026-11-03 18:47", 1),
        (6, "Su código de verificación es 448812. No lo comparta.", None, 2, "SMS", "2026-11-05 07:02", 0),
        (7, "Foto del cableado", None, 1, "iMessage", "2026-11-04 11:30", 1),
    ]
    for rid, txt, ab, h, srv, f, yo in msgs:
        con.execute("INSERT INTO message VALUES(?,?,?,?,?,?,?,?,?,NULL,NULL,?,?,?)",
                    (rid, f"g{rid}", txt, ab, h, srv, nb(f), nb(f) + 60e9 if not yo else 0, nb(f) + 2e9, yo, 1, 1 if rid == 7 else 0))
        con.execute("INSERT INTO chat_message_join VALUES(?,?,?)", (h, rid, nb(f)))
    con.execute("INSERT INTO attachment VALUES(1,'a1','~/Library/SMS/Attachments/ab/12/A1/IMG_0201.jpeg','image/jpeg','IMG_0201.jpeg',2048)")
    con.execute("INSERT INTO message_attachment_join VALUES(7,1)")
    con.execute("INSERT INTO chat_recoverable_message_join VALUES(1,5,?)", (nb("2026-11-20 22:10"),))
    con.execute("INSERT INTO message VALUES(8,'g8','Te paso la clave del iCloud de ella: Clave.2026, bórralo después',NULL,1,'iMessage',?,0,0,NULL,NULL,0,1,0)",
                (nb("2026-11-03 19:02"),))
    con.commit()
    con.execute("DELETE FROM message WHERE ROWID=8")
    # Mensajes que luego se borran: quedan en páginas libres para la prueba de recuperación
    for i in range(400):
        con.execute("INSERT INTO basura(t) VALUES(?)", (f"Borrar este chat antes de que lo revisen número {i}",))
    con.commit()
    con.execute("DELETE FROM basura")
    con.commit()
    con.close()


def whatsapp(p):
    con = sqlite3.connect(p)
    con.executescript("""
    CREATE TABLE ZWACHATSESSION(Z_PK INTEGER PRIMARY KEY, ZCONTACTJID TEXT, ZPARTNERNAME TEXT, ZSESSIONTYPE INTEGER);
    CREATE TABLE ZWAGROUPMEMBER(Z_PK INTEGER PRIMARY KEY, ZMEMBERJID TEXT, ZCONTACTNAME TEXT);
    CREATE TABLE ZWAMEDIAITEM(Z_PK INTEGER PRIMARY KEY, ZMESSAGE INTEGER, ZMEDIALOCALPATH TEXT, ZLATITUDE REAL, ZLONGITUDE REAL, ZTITLE TEXT, ZFILESIZE INTEGER, ZMOVIEDURATION INTEGER);
    CREATE TABLE ZWAMESSAGE(Z_PK INTEGER PRIMARY KEY, ZTEXT TEXT, ZMESSAGEDATE REAL, ZSENTDATE REAL, ZISFROMME INTEGER,
      ZCHATSESSION INTEGER, ZFROMJID TEXT, ZTOJID TEXT, ZMESSAGETYPE INTEGER, ZGROUPMEMBER INTEGER, ZMEDIAITEM INTEGER,
      ZPUSHNAME TEXT, ZMESSAGESTATUS INTEGER, ZSTARRED INTEGER);
    """)
    con.execute("INSERT INTO ZWACHATSESSION VALUES(1,'50488776655@s.whatsapp.net','Ing. Mario Redes',0),(2,'120363@g.us','Familia',1)")
    con.execute("INSERT INTO ZWAGROUPMEMBER VALUES(1,'50411112222@s.whatsapp.net','Tía Ana')")
    con.execute("INSERT INTO ZWAMEDIAITEM VALUES(1,4,'Media/50488776655@s.whatsapp.net/a/b/foto_router.jpg',NULL,NULL,NULL,1024,NULL)")
    con.execute("INSERT INTO ZWAMEDIAITEM VALUES(2,5,NULL,14.0948,-87.1872,'Ubicación actual',NULL,NULL)")
    filas = [
        (1, "Doña, ya configuré el Deco nuevo", "2026-11-06 14:00", 0, 1, 0, None, None),
        (2, "Gracias, ¿quién más tiene la contraseña?", "2026-11-06 14:05", 1, 1, 0, None, None),
        (3, "Solo yo y el señor de la casa", "2026-11-06 14:07", 0, 1, 0, None, None),
        (4, None, "2026-11-06 14:10", 0, 1, 1, None, 1),
        (5, None, "2026-11-08 19:30", 0, 1, 5, None, 2),
        (6, None, "2026-11-09 08:00", 0, 1, 14, None, None),
        (7, "¿Ya llegaste a la casa?", "2026-11-09 18:00", 0, 2, 0, 1, None),
    ]
    for pk, txt, f, yo, ses, tipo, gm, mi in filas:
        con.execute("INSERT INTO ZWAMESSAGE VALUES(?,?,?,?,?,?,?,?,?,?,?,NULL,NULL,?)",
                    (pk, txt, c(f), c(f), yo, ses, None if yo else "x", None, tipo, gm, mi, 1 if pk == 3 else 0))
    con.commit()
    con.close()


def llamadas(p):
    con = sqlite3.connect(p)
    con.execute("""CREATE TABLE ZCALLRECORD(Z_PK INTEGER PRIMARY KEY, ZADDRESS BLOB, ZDATE REAL, ZDURATION REAL, ZORIGINATED INTEGER,
                   ZANSWERED INTEGER, ZCALLTYPE INTEGER, ZSERVICE_PROVIDER TEXT, ZNAME TEXT, ZLOCATION TEXT, ZISO_COUNTRY_CODE TEXT)""")
    for i, (num, f, d, o, a, t, prov) in enumerate([
            ("+50499887766", "2026-11-02 09:10", 182, 1, 1, 1, "com.apple.Telephony"),
            ("+50499887766", "2026-11-03 21:40", 0, 0, 0, 1, "com.apple.Telephony"),
            ("50488776655", "2026-11-06 13:55", 64, 0, 1, 0, "net.whatsapp.WhatsApp"),
            ("carlos@icloud.com", "2026-11-07 20:00", 300, 1, 1, 16, "com.apple.FaceTime")], 1):
        con.execute("INSERT INTO ZCALLRECORD VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (i, num.encode(), c(f), d, o, a, t, prov, None, "Honduras", "hn"))
    con.commit()
    con.close()


def contactos(p):
    con = sqlite3.connect(p)
    con.executescript("""CREATE TABLE ABPerson(ROWID INTEGER PRIMARY KEY, First TEXT, Middle TEXT, Last TEXT, Organization TEXT,
                         Note TEXT, CreationDate REAL, ModificationDate REAL);
                         CREATE TABLE ABMultiValue(UID INTEGER PRIMARY KEY, record_id INTEGER, property INTEGER, label INTEGER, value TEXT);
                         CREATE TABLE ABMultiValueLabel(ROWID INTEGER PRIMARY KEY, value TEXT);""")
    con.execute("INSERT INTO ABMultiValueLabel VALUES(1,'_$!<Mobile>!$_'),(2,'_$!<Work>!$_')")
    con.execute("INSERT INTO ABPerson VALUES(1,'Carlos',NULL,'Técnico','ICHA LLC','Instaló cámaras',?,?)", (c("2026-10-01 10:00"), c("2026-11-01 10:00")))
    con.execute("INSERT INTO ABPerson VALUES(2,'Mario',NULL,'Redes',NULL,NULL,?,?)", (c("2026-11-05 10:00"), c("2026-11-05 10:00")))
    con.execute("INSERT INTO ABMultiValue VALUES(1,1,3,1,'+504 9988-7766'),(2,1,4,2,'carlos@icha.example'),(3,2,3,1,'+504 8877-6655')")
    con.commit()
    con.close()


def fotos(p, media_dir):
    con = sqlite3.connect(p)
    con.executescript("""CREATE TABLE ZASSET(Z_PK INTEGER PRIMARY KEY, ZDIRECTORY TEXT, ZFILENAME TEXT, ZDATECREATED REAL, ZMODIFICATIONDATE REAL,
        ZADDEDDATE REAL, ZLATITUDE REAL, ZLONGITUDE REAL, ZKIND INTEGER, ZTRASHEDSTATE INTEGER, ZTRASHEDDATE REAL, ZHIDDEN INTEGER,
        ZFAVORITE INTEGER, ZUUID TEXT);
        CREATE TABLE ZADDITIONALASSETATTRIBUTES(Z_PK INTEGER PRIMARY KEY, ZASSET INTEGER, ZORIGINALFILENAME TEXT,
        ZIMPORTEDBYBUNDLEIDENTIFIER TEXT, ZTIMEZONENAME TEXT);""")
    datos = [(1, "IMG_0101.JPG", "2026-11-04 11:25", 14.0723, -87.1921, 0, 0),
             (2, "IMG_0102.JPG", "2026-11-08 19:28", 14.0948, -87.1872, 0, 0),
             (3, "IMG_0103.JPG", "2026-11-10 07:45", -180, -180, 1, 1)]
    for pk, fn, f, la, lo, tr, wa in datos:
        con.execute("INSERT INTO ZASSET VALUES(?,?,?,?,?,?,?,?,0,?,?,0,0,?)",
                    (pk, "DCIM/100APPLE", fn, c(f), c(f), c(f), la, lo, tr, c("2026-11-21 23:00") if tr else None, f"UUID-{pk}"))
        con.execute("INSERT INTO ZADDITIONALASSETATTRIBUTES VALUES(?,?,?,?,?)",
                    (pk, pk, fn, "net.whatsapp.WhatsApp" if wa else None, "America/Tegucigalpa"))
        imagen(media_dir / fn, fn, la if la != -180 else None, lo if lo != -180 else None)
    con.commit()
    con.close()


def imagen(ruta, texto, lat=None, lon=None):
    from PIL import Image, ImageDraw
    ruta.parent.mkdir(parents=True, exist_ok=True)
    im = Image.new("RGB", (480, 360), (40, 70, 110))
    d = ImageDraw.Draw(im)
    d.rectangle((20, 20, 460, 340), outline=(240, 240, 240), width=3)
    d.text((40, 160), f"Imagen simulada\n{texto}", fill=(255, 255, 255))
    ex = Image.Exif()
    ex[0x010F], ex[0x0110] = "Apple", "iPhone 13"
    if lat is not None:
        def dms(v):
            v = abs(v); g = int(v); m = int((v - g) * 60); s = round(((v - g) * 60 - m) * 60, 2)
            return (g, m, s)
        ex[0x8825] = {1: "N" if lat >= 0 else "S", 2: dms(lat), 3: "E" if lon >= 0 else "W", 4: dms(lon)}
    im.save(ruta, "JPEG", exif=ex)


def safari(p):
    con = sqlite3.connect(p)
    con.executescript("""CREATE TABLE history_items(id INTEGER PRIMARY KEY, url TEXT, visit_count INTEGER);
                         CREATE TABLE history_visits(id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL, title TEXT, load_successful INTEGER);
                         CREATE TABLE history_tombstones(id INTEGER PRIMARY KEY, start_time REAL, end_time REAL, url TEXT, generation INTEGER);""")
    con.execute("INSERT INTO history_tombstones VALUES(1,?,?,'https://www.tracksolidpro.com/login',1)", (c("2026-11-03 17:00"), c("2026-11-03 18:00")))
    for i, (u, t, f) in enumerate([("https://www.hik-connect.com/", "Hik-Connect", "2026-11-03 18:50"),
                                    ("https://www.google.com/search?q=como+saber+si+me+rastrean+el+iphone", "Google", "2026-11-12 22:10"),
                                    ("https://support.apple.com/es-es/HT212650", "Comprobar acceso al iPhone", "2026-11-12 22:14")], 1):
        con.execute("INSERT INTO history_items VALUES(?,?,1)", (i, u))
        con.execute("INSERT INTO history_visits VALUES(?,?,?,?,1)", (i, i, c(f), t))
    con.commit()
    con.close()


def notas(p):
    def pb_len(campo, datos):
        k = (campo << 3) | 2
        n = len(datos)
        v = bytearray()
        while True:
            b = n & 0x7F; n >>= 7
            v.append(b | (0x80 if n else 0))
            if not n:
                break
        return bytes([k]) + bytes(v) + datos
    texto = "Claves:\nRouter admin / Tegus2026!\nCámaras: usuario carlos".encode()
    blob = gzip.compress(pb_len(2, pb_len(3, pb_len(2, texto))))
    con = sqlite3.connect(p)
    con.executescript("""CREATE TABLE ZICNOTEDATA(Z_PK INTEGER PRIMARY KEY, ZDATA BLOB);
        CREATE TABLE ZICCLOUDSYNCINGOBJECT(Z_PK INTEGER PRIMARY KEY, ZTITLE1 TEXT, ZSNIPPET TEXT, ZCREATIONDATE3 REAL,
        ZMODIFICATIONDATE1 REAL, ZMARKEDFORDELETION INTEGER, ZISPASSWORDPROTECTED INTEGER, ZNOTEDATA INTEGER,
        ZFOLDER INTEGER, ZFOLDERTYPE INTEGER);""")
    con.execute("INSERT INTO ZICCLOUDSYNCINGOBJECT VALUES(10,'Eliminado recientemente',NULL,NULL,NULL,0,0,NULL,NULL,1)")
    con.execute("INSERT INTO ZICNOTEDATA VALUES(2,?)", (gzip.compress(pb_len(2, pb_len(3, pb_len(2, "Número del técnico nuevo: 9876-5432".encode())))),))
    con.execute("INSERT INTO ZICCLOUDSYNCINGOBJECT VALUES(2,'Técnico','Número del técnico…',?,?,0,0,2,10,NULL)",
                (c("2026-11-15 10:00"), c("2026-11-19 21:00")))
    con.execute("INSERT INTO ZICNOTEDATA VALUES(1,?)", (blob,))
    con.execute("INSERT INTO ZICCLOUDSYNCINGOBJECT VALUES(1,'Claves','Router admin…',?,?,0,0,1,NULL,NULL)", (c("2026-10-20 10:00"), c("2026-11-02 08:00")))
    con.commit()
    con.close()


def calendario(p):
    con = sqlite3.connect(p)
    con.executescript("""CREATE TABLE Location(ROWID INTEGER PRIMARY KEY, title TEXT);
        CREATE TABLE CalendarItem(ROWID INTEGER PRIMARY KEY, summary TEXT, description TEXT, start_date REAL, end_date REAL, location_id INTEGER);""")
    con.execute("INSERT INTO Location VALUES(1,'Casa')")
    con.execute("INSERT INTO CalendarItem VALUES(1,'Visita técnico de cámaras','Revisión del NVR',?,?,1)", (c("2026-11-02 10:00"), c("2026-11-02 12:00")))
    con.commit()
    con.close()


def cuentas(p):
    con = sqlite3.connect(p)
    con.executescript("""CREATE TABLE ZACCOUNTTYPE(Z_PK INTEGER PRIMARY KEY, ZACCOUNTTYPEDESCRIPTION TEXT);
        CREATE TABLE ZACCOUNT(Z_PK INTEGER PRIMARY KEY, ZUSERNAME TEXT, ZACCOUNTDESCRIPTION TEXT, ZDATE REAL, ZACCOUNTTYPE INTEGER);""")
    con.execute("INSERT INTO ZACCOUNTTYPE VALUES(1,'iCloud'),(2,'Gmail')")
    con.execute("INSERT INTO ZACCOUNT VALUES(1,'titular@icloud.example','iCloud',?,1),(2,'otra.cuenta@gmail.example','Gmail',?,2)",
                (c("2024-01-10 09:00"), c("2026-10-28 16:20")))
    con.commit()
    con.close()


def uso_datos(p):
    con = sqlite3.connect(p)
    con.executescript("""CREATE TABLE ZPROCESS(Z_PK INTEGER PRIMARY KEY, ZPROCNAME TEXT, ZBUNDLENAME TEXT, ZFIRSTTIMESTAMP REAL, ZTIMESTAMP REAL);
        CREATE TABLE ZLIVEUSAGE(Z_PK INTEGER PRIMARY KEY, ZHASPROCESS INTEGER, ZTIMESTAMP REAL, ZWIFIIN REAL, ZWIFIOUT REAL, ZWWANIN REAL, ZWWANOUT REAL);""")
    for pk, proc, bundle, f1, f2, wi, wo, mi, mo in [
            (1, "WhatsApp", "net.whatsapp.WhatsApp", "2025-03-01 08:00", "2026-12-05 09:00", 9.1e9, 2.2e9, 1.4e9, 3e8),
            (2, "Tracksolid Pro", "com.jimi.tracksolidpro", "2026-11-03 18:40", "2026-12-05 09:30", 2e6, 8.4e7, 5e5, 3.1e7),
            (3, "GeoZilla", "com.geozilla.family", "2026-11-03 18:41", "2026-12-04 22:10", 1e6, 2.5e7, 2e5, 1e7),
            (4, "Hik-Connect", "com.hikvision.hikconnect", "2026-10-01 10:00", "2026-12-05 07:00", 6e8, 1e7, 2e8, 4e6)]:
        con.execute("INSERT INTO ZPROCESS VALUES(?,?,?,?,?)", (pk, proc, bundle, c(f1), c(f2)))
        con.execute("INSERT INTO ZLIVEUSAGE VALUES(?,?,?,?,?,?,?)", (pk, pk, c(f2), wi, wo, mi, mo))
    con.commit()
    con.close()


def main(salida):
    salida = Path(salida)
    b = salida / UDID
    b.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp())
    archivos = {}

    def registrar(dom, rel, contenido_path):
        archivos[(dom, rel)] = contenido_path

    sms(tmp / "sms.db"); registrar("HomeDomain", "Library/SMS/sms.db", tmp / "sms.db")
    imagen(tmp / "IMG_0201.jpeg", "Adjunto iMessage: cableado", 14.0723, -87.1921)
    registrar("MediaDomain", "Library/SMS/Attachments/ab/12/A1/IMG_0201.jpeg", tmp / "IMG_0201.jpeg")
    whatsapp(tmp / "ChatStorage.sqlite")
    registrar("AppDomainGroup-group.net.whatsapp.WhatsApp.shared", "ChatStorage.sqlite", tmp / "ChatStorage.sqlite")
    imagen(tmp / "foto_router.jpg", "WhatsApp: foto del router")
    registrar("AppDomainGroup-group.net.whatsapp.WhatsApp.shared", "Message/Media/50488776655@s.whatsapp.net/a/b/foto_router.jpg", tmp / "foto_router.jpg")
    llamadas(tmp / "CallHistory.storedata"); registrar("HomeDomain", "Library/CallHistoryDB/CallHistory.storedata", tmp / "CallHistory.storedata")
    contactos(tmp / "AddressBook.sqlitedb"); registrar("HomeDomain", "Library/AddressBook/AddressBook.sqlitedb", tmp / "AddressBook.sqlitedb")
    mdir = tmp / "dcim"
    fotos(tmp / "Photos.sqlite", mdir); registrar("CameraRollDomain", "Media/PhotoData/Photos.sqlite", tmp / "Photos.sqlite")
    for f in mdir.iterdir():
        registrar("CameraRollDomain", f"Media/DCIM/100APPLE/{f.name}", f)
    safari(tmp / "History.db"); registrar("HomeDomain", "Library/Safari/History.db", tmp / "History.db")
    imagen(tmp / "mini_0099.jpg", "Miniatura de foto borrada IMG_0099")
    registrar("CameraRollDomain", "Media/PhotoData/Thumbnails/V2/DCIM/100APPLE/IMG_0099.JPG/5005.JPG", tmp / "mini_0099.jpg")
    uso_datos(tmp / "DataUsage.sqlite"); registrar("WirelessDomain", "Library/Databases/DataUsage.sqlite", tmp / "DataUsage.sqlite")
    notas(tmp / "NoteStore.sqlite"); registrar("AppDomainGroup-group.com.apple.notes", "NoteStore.sqlite", tmp / "NoteStore.sqlite")
    calendario(tmp / "Calendar.sqlitedb"); registrar("HomeDomain", "Library/Calendar/Calendar.sqlitedb", tmp / "Calendar.sqlitedb")
    cuentas(tmp / "Accounts3.sqlite"); registrar("HomeDomain", "Library/Accounts/Accounts3.sqlite", tmp / "Accounts3.sqlite")
    wifi = {"List of known networks": [{"SSID_STR": "Casa_Perez_5G", "BSSID": "a4:2b:b0:11:22:33",
                                        "lastJoined": datetime(2026, 11, 20, 3, 0, tzinfo=timezone.utc)},
                                       {"SSID_STR": "Oficina_Tecnico", "BSSID": "f0:9f:c2:44:55:66",
                                        "lastJoined": datetime(2026, 11, 3, 23, 0, tzinfo=timezone.utc)}]}
    (tmp / "wifi.plist").write_bytes(plistlib.dumps(wifi))
    registrar("SystemPreferencesDomain", "SystemConfiguration/com.apple.wifi.plist", tmp / "wifi.plist")
    (tmp / "cc.plist").write_bytes(plistlib.dumps({"IsSupervised": False, "OrganizationName": "", "ConfigurationWasApplied": True}))
    registrar("SystemPreferencesDomain", "ConfigurationProfiles/CloudConfigurationDetails.plist", tmp / "cc.plist")

    man = sqlite3.connect(b / "Manifest.db")
    man.execute("CREATE TABLE Files(fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)")
    for (dom, rel), src in archivos.items():
        fid = hashlib.sha1(f"{dom}-{rel}".encode()).hexdigest()
        (b / fid[:2]).mkdir(exist_ok=True)
        (b / fid[:2] / fid).write_bytes(src.read_bytes())
        meta = plistlib.dumps({"$version": 100000, "$archiver": "NSKeyedArchiver",
                               "$top": {"root": plistlib.UID(1)},
                               "$objects": ["$null", {"Size": src.stat().st_size, "LastModified": int(c("2026-11-25 10:00") + COCOA),
                                                      "Birth": int(c("2026-10-01 10:00") + COCOA), "ProtectionClass": 3}]},
                              fmt=plistlib.FMT_BINARY)
        man.execute("INSERT INTO Files VALUES(?,?,?,1,?)", (fid, dom, rel, meta))
    man.commit()
    man.close()
    (b / "Manifest.plist").write_bytes(plistlib.dumps({"IsEncrypted": False, "Version": "10.0",
        "Applications": {"com.apple.mobilesafari": {}, "net.whatsapp.WhatsApp": {}, "com.jimi.tracksolidpro": {},
                         "com.geozilla.family": {}, "com.callapp.contacts": {}, "com.hikvision.hikconnect": {}},
        "Lockdown": {"DeviceName": "iPhone de Ana (SIMULADO)", "ProductType": "iPhone14,5", "ProductVersion": "18.6",
                     "SerialNumber": "SIMULADO123", "UniqueDeviceID": UDID}}))
    (b / "Info.plist").write_bytes(plistlib.dumps({"Device Name": "iPhone de Ana (SIMULADO)", "Product Type": "iPhone14,5",
        "Product Version": "18.6", "Serial Number": "SIMULADO123", "Unique Identifier": UDID, "IMEI": "350000000000001",
        "Phone Number": "+504 9900-0000", "Last Backup Date": datetime(2026, 12, 5, 16, 0, tzinfo=timezone.utc)}))
    print(f"Copia simulada creada en {b} ({len(archivos)} archivos)")
    return b


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "copia_simulada")
