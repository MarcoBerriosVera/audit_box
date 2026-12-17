"""
audit_box — Orquestador Fase 1
================================
Detecta tipo de objetivo y lanza los módulos correspondientes.
"""
import re, ipaddress
from pathlib import Path
from urllib.parse import urlparse
from modules import net, web, dns, meta


def detectar_tipo(objetivo: str) -> str:
    """ip | url | archivo | carpeta"""
    p = Path(objetivo)
    if p.is_dir():  return "carpeta"
    if p.is_file(): return "archivo"
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", objetivo): return "ip"
    return "url"  # dominio o URL


# Nombre de host válido: etiquetas de letras, números y guiones,
# sin guion al inicio ni al final de cada etiqueta.
_HOSTNAME = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$")


def validar_objetivo(objetivo: str) -> dict:
    """Revisa el objetivo antes de pasarlo a nmap, dig, whois, nikto o whatweb.

    Devuelve {"tipo", "host"}. Lanza ValueError si el objetivo no es una
    ruta local, una IP o un dominio/URL http(s) válido. Esto evita que un
    texto como "-oNsalida.txt" llegue a las herramientas como una opción.
    """
    objetivo = (objetivo or "").strip()
    if not objetivo:
        raise ValueError("objetivo vacío")

    tipo = detectar_tipo(objetivo)
    if tipo in ("archivo", "carpeta"):
        return {"tipo": tipo, "host": None}

    if objetivo.startswith("-") or any(c.isspace() for c in objetivo):
        raise ValueError("el objetivo no puede empezar con guion ni tener espacios")

    if tipo == "ip":
        try:
            ipaddress.ip_address(objetivo)
        except ValueError:
            raise ValueError(f"IP no válida: {objetivo}")
        return {"tipo": "ip", "host": objetivo}

    # Dominio o URL
    if "://" in objetivo:
        p = urlparse(objetivo)
        if p.scheme not in ("http", "https"):
            raise ValueError("solo se aceptan URLs http o https")
        host = p.hostname or ""
    else:
        host = objetivo.split("/")[0].split(":")[0]

    try:
        ipaddress.ip_address(host)
        return {"tipo": "url", "host": host}
    except ValueError:
        pass
    if not _HOSTNAME.match(host):
        raise ValueError(f"dominio no válido: {host}")
    return {"tipo": "url", "host": host.rstrip(".")}


MODULOS_FASE1 = {
    "ip":      ["red", "dns"],
    "url":     ["dns", "web", "red"],
    "archivo": ["meta"],
    "carpeta": ["meta"],
}


def auditar(objetivo: str, callback=None) -> dict:
    def cb(modulo, msg):
        if callback: callback(modulo, msg)

    objetivo = objetivo.strip()
    validado = validar_objetivo(objetivo)   # ValueError si no es válido
    tipo, host = validado["tipo"], validado["host"]
    cb("sistema", f"Objetivo detectado: {objetivo} → tipo: {tipo}")

    hallazgos = []
    modulos_activos = MODULOS_FASE1.get(tipo, ["web"])

    if "red" in modulos_activos:
        hallazgos += net.run(host, cb)

    if "dns" in modulos_activos:
        hallazgos += dns.run(host, cb)

    if "web" in modulos_activos:
        hallazgos += web.run(objetivo, cb)

    if "meta" in modulos_activos:
        hallazgos += meta.run(objetivo, cb)

    # Ordenar por severidad
    SEV = {"critico":0,"alto":1,"medio":2,"bajo":3,"info":4}
    hallazgos.sort(key=lambda h: SEV.get(h.get("severidad","info"), 4))

    resumen = {s: sum(1 for h in hallazgos if h.get("severidad")==s)
               for s in ("critico","alto","medio","bajo","info")}

    cb("done", f"Completado — {sum(resumen.values())} hallazgos")
    return {"objetivo": objetivo, "tipo": tipo,
            "resumen": resumen, "hallazgos": hallazgos}
