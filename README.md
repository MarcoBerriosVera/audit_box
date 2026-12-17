# 🔍 audit_box

Herramienta de auditoría de seguridad con interfaz web. Recibe un objetivo (una IP, un dominio o URL, un archivo o una carpeta), detecta qué es, ejecuta las revisiones que corresponden y entrega un informe HTML con los hallazgos ordenados por severidad.

> Proyecto personal desarrollado durante mi formación como Técnico en Informática mención Ciberseguridad (CFT Estatal).

> ⚠️ **Uso exclusivo en sistemas propios o con autorización expresa.** Escanear equipos o sitios de terceros sin permiso puede ser ilegal.

---

## Qué problema resuelve

Una primera revisión de seguridad obliga a correr varias herramientas por separado (nmap, dig, whois, nikto, exiftool) y luego juntar los resultados a mano. audit_box las lanza según el tipo de objetivo, traduce la salida a hallazgos con severidad (crítico, alto, medio, bajo, info) y arma un informe que se puede entregar.

## Cómo funciona

1. `app.py` (Flask) recibe el objetivo desde el navegador, lo valida y crea una auditoría con su propio ID.
2. `scanner.py` detecta el tipo de objetivo y elige los módulos:

   | Tipo de objetivo | Módulos que corren |
   |---|---|
   | IP | Red, DNS |
   | Dominio o URL | DNS, Web, Red |
   | Archivo o carpeta | Metadatos |

3. Cada módulo devuelve hallazgos con severidad, descripción y evidencia. El progreso se ve en vivo en la página de la auditoría.
4. `report_generator.py` arma el informe HTML con resumen, recomendaciones y detalle por módulo. El resultado también se puede descargar en JSON.

| Módulo | Archivo | Qué revisa |
|---|---|---|
| **Red** | `modules/net.py` | Puertos, servicios y versiones con nmap, scripts de vulnerabilidades y puertos de riesgo (Telnet, FTP, SMB, RDP, bases de datos expuestas) |
| **DNS y WHOIS** | `modules/dns.py` | Registros A, MX, NS, TXT, CNAME y SOA, WHOIS, intento de transferencia de zona (AXFR), subdominios comunes, SPF, DMARC y DKIM |
| **Web** | `modules/web.py` | Cabeceras de seguridad (HSTS, CSP, X-Frame-Options), certificado TLS, cookies, rutas sensibles, `robots.txt`, métodos HTTP, whatweb y nikto |
| **Metadatos** | `modules/meta.py` | EXIF y GPS en imágenes, metadatos de PDF y Office, ejecutables PE y ELF, hashes, tipo real por *magic bytes* y strings |

## Decisiones de seguridad

Una herramienta de seguridad también tiene que ser segura:

- **Validación del objetivo** antes de llamar a cualquier herramienta: solo pasan IPs válidas, dominios válidos, URLs `http`/`https` y rutas locales. Un texto que empieza con guion (por ejemplo `-oNsalida.txt`) se rechaza, para que nmap no lo lea como una opción.
- **Escape de HTML** en la página y en el informe: banners, cabeceras o EXIF del objetivo se muestran como texto, así que un sitio malicioso no puede inyectar código en el informe.
- **Solo local**: la interfaz escucha en `127.0.0.1`, porque no tiene usuarios ni contraseñas.

## Instalación

Pensado para Kali Linux, Debian o Ubuntu.

```bash
chmod +x instalar.sh
./instalar.sh
```

El script instala nmap, nikto, whatweb, exiftool, dig, whois y las dependencias de Python. Si solo quieres las dependencias de Python:

```bash
pip install -r requirements.txt
```

## Uso

```bash
python3 app.py
```

Abre `http://127.0.0.1:5000`, escribe el objetivo y sigue el progreso. Al terminar, el informe queda en `/scan/<id>/reporte` y el JSON en `/scan/<id>/json`.

La detección de sistema operativo de nmap necesita privilegios de administrador; sin ellos, el módulo de red revisa puertos y servicios igual y avisa que la omitió.

## Estado del proyecto y limitaciones

Versión 1, pensada para uso local por una sola persona.

- Sin usuarios ni contraseñas: no exponer a la red.
- Las auditorías corren en hilos dentro del mismo proceso; no hay cola de trabajos.
- Aún no hay pruebas automatizadas.

Próximos pasos: pruebas de cada módulo con salidas de ejemplo, exportar el informe a PDF y sumar nuclei como módulo.

## Estructura

```
audit_box/
├── app.py               Interfaz web (Flask)
├── scanner.py           Orquestador de módulos
├── report_generator.py  Informe HTML
├── modules/
│   ├── net.py
│   ├── dns.py
│   ├── web.py
│   └── meta.py
├── instalar.sh
└── requirements.txt
```

## Autor

**Marco Berríos Vera**, Técnico en Informática mención Ciberseguridad.
