# Verificador de Certificados HTTPS y Notificaciones

Este proyecto es una herramienta en Python que verifica los certificados SSL de una lista de sitios web y envía notificaciones por correo electrónico si encuentra certificados inválidos, expirados o a punto de caducar.

## Funcionalidades

- Verifica certificados SSL para una lista de URLs.
- Envía alertas por correo electrónico cuando se detectan certificados problemáticos.
- Avisa cuando a un certificado le quedan menos de 30 días para caducar.
- Detecta certificados revocados mediante OCSP, si la autoridad emisora lo ofrece. Si la consulta falla, se anota en el log sin enviar aviso.
- Registra información detallada sobre el estado de los certificados.

## Requisitos

- Python 3.x
- Acceso a un servidor SMTP con STARTTLS para enviar correos.

## Instalación

1. Clona este repositorio.
2. Asegúrate de tener Python instalado.
3. Instala las dependencias: `pip install -r requirements.txt`.

## Uso

1. Edita `websites.txt` para incluir las URLs que deseas verificar (una por línea; `https://` es opcional y las líneas que empiezan por `#` se ignoran).
2. Edita `emails.txt` para incluir las direcciones de correo electrónico que recibirán las notificaciones (una por línea).
3. Configura el servidor SMTP (ver [Configuración](#configuración)).
4. Ejecuta el script principal:

   ```
   python main.py
   ```

El script verificará todos los certificados y enviará un correo si hay problemas, indicando la causa de cada uno. Los fallos de conexión se reintentan antes de avisar.

El código de salida es `0` si la ejecución se completó (aunque haya certificados con problemas, siempre que se haya enviado el aviso) y `1` si no hay URLs que verificar o no se pudo avisar a todos los destinatarios.

## Archivos

- `main.py`: Script principal.
- `requirements.txt`: Dependencias.
- `websites.txt`: Lista de URLs a verificar.
- `emails.txt`: Lista de correos electrónicos para notificaciones.
- `test_main.py`: Pruebas (`python -m unittest`).

## Configuración

El envío de correos se configura con variables de entorno:

| Variable | Descripción |
| --- | --- |
| `SMTP_SERVER` | Servidor SMTP (obligatoria) |
| `SMTP_PORT` | Puerto (por defecto `587`) |
| `SMTP_USERNAME` | Usuario y remitente (obligatoria) |
| `SMTP_PASSWORD` | Contraseña (obligatoria) |

La antelación del aviso de caducidad se cambia en la constante `EXPIRY_WARNING_DAYS` de `main.py`.
