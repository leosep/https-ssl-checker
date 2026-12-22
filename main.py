import logging
import os
import smtplib
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from email.mime.text import MIMEText
from pathlib import Path
from urllib.parse import urlparse

BASE_DIR = Path(__file__).resolve().parent

TIMEOUT = 10  # seconds, for each network operation
ATTEMPTS = 3  # tries per site before reporting a connection problem
RETRY_DELAY = 1  # seconds, multiplied by the attempt number
MAX_WORKERS = 10
EXPIRY_WARNING_DAYS = 30  # alert when a certificate expires within this many days


def load_lines(filename):
    """Return the unique entries of a file, ignoring blank lines and # comments."""
    try:
        # utf-8-sig drops the BOM that Windows editors may add
        text = (BASE_DIR / filename).read_text(encoding='utf-8-sig')
    except (OSError, UnicodeDecodeError) as e:
        logging.error(f"Error reading {filename}: {e}")
        return []
    lines = (line.strip() for line in text.splitlines())
    return list(dict.fromkeys(l for l in lines if l and not l.startswith('#')))


def parse_target(url):
    """Return (hostname, port); the scheme is optional. Raises ValueError."""
    parsed = urlparse(url if '://' in url else f'//{url}')
    if not parsed.hostname:
        raise ValueError("no hostname")
    return parsed.hostname, parsed.port or 443


def check_ssl_certificate(url):
    """Return None if the certificate is valid and not about to expire, or the problem."""
    try:
        hostname, port = parse_target(url)
    except ValueError as e:
        logging.error(f"Invalid URL {url}: {e}")
        return f"URL no válida: {e}"

    # The default context verifies the chain, the hostname and the expiry date
    context = ssl.create_default_context()

    for attempt in range(1, ATTEMPTS + 1):
        try:
            with socket.create_connection((hostname, port), timeout=TIMEOUT) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssl_sock:
                    not_after = ssl_sock.getpeercert()['notAfter']
            break
        except ssl.SSLCertVerificationError as e:
            # Retrying won't fix a bad certificate
            logging.warning(f"Certificate for {url} is invalid: {e.verify_message}")
            return f"certificado inválido: {e.verify_message}"
        except (OSError, UnicodeError) as e:
            error = e
            logging.warning(f"Attempt {attempt}/{ATTEMPTS} failed for {url}: {e}")
            if attempt < ATTEMPTS:
                time.sleep(RETRY_DELAY * attempt)
    else:
        logging.error(f"Could not check certificate for {url}: {error}")
        return f"no se pudo verificar: {error}"

    expires = ssl.cert_time_to_seconds(not_after)
    days_left = int((expires - time.time()) // 86400)
    if days_left < EXPIRY_WARNING_DAYS:
        date = time.strftime('%Y-%m-%d', time.gmtime(expires))
        logging.warning(f"Certificate for {url} expires on {date} ({days_left} days left)")
        return f"el certificado caduca pronto: {date} (días restantes: {days_left})"

    logging.info(f"Certificate for {url} is valid ({days_left} days left)")
    return None


def send_notification_email(emails, problems):
    """Email the problems ({url: description}). Return True if everyone was accepted."""
    server_name = os.environ.get('SMTP_SERVER')
    username = os.environ.get('SMTP_USERNAME')
    password = os.environ.get('SMTP_PASSWORD')
    if not (server_name and username and password):
        logging.error("Email not sent: set SMTP_SERVER, SMTP_USERNAME and SMTP_PASSWORD")
        return False

    body = "Se detectaron problemas al verificar los certificados SSL de estos sitios:\n\n"
    body += "\n".join(f"{url} - {problem}" for url, problem in problems.items())

    try:
        port = int(os.environ.get('SMTP_PORT') or 587)
        msg = MIMEText(body, 'plain', 'utf-8')
        msg['From'] = username
        msg['To'] = ', '.join(emails)
        msg['Subject'] = 'Alerta de Certificado SSL'

        with smtplib.SMTP(server_name, port, timeout=TIMEOUT) as server:
            server.starttls(context=ssl.create_default_context())
            server.login(username, password)
            refused = server.sendmail(username, emails, msg.as_string())
    except (OSError, smtplib.SMTPException, ValueError) as e:
        logging.error(f"Failed to send notification email: {e}")
        return False

    if refused:
        logging.error(f"Recipients refused by the server: {', '.join(refused)}")
        return False
    logging.info("Notification email sent successfully")
    return True


def main():
    """Return 0 if the run completed, 1 if sites could not be loaded or alerts not sent."""
    urls = load_lines('websites.txt')
    if not urls:
        logging.error("No URLs found in websites.txt")
        return 1

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        results = dict(zip(urls, executor.map(check_ssl_certificate, urls)))
    problems = {url: problem for url, problem in results.items() if problem}

    if not problems:
        logging.info("All certificates are valid and none is about to expire")
        return 0

    logging.warning(f"Problems found in {len(problems)} of {len(urls)} sites")
    emails = load_lines('emails.txt')
    if not emails:
        logging.error("No emails found in emails.txt, nobody was notified")
        return 1
    return 0 if send_notification_email(emails, problems) else 1


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
    sys.exit(main())
