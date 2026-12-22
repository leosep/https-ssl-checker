import logging
import os
import smtplib
import ssl
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID, NameOID

import main

SMTP_ENV = {'SMTP_SERVER': 'smtp.test', 'SMTP_USERNAME': 'a@test', 'SMTP_PASSWORD': 'x'}


class LoadLinesTest(unittest.TestCase):
    def load(self, data):
        with tempfile.TemporaryDirectory() as d, patch.object(main, 'BASE_DIR', Path(d)):
            if data is not None:
                (Path(d) / 'f.txt').write_bytes(data)
            return main.load_lines('f.txt')

    def test_bom_comments_blanks_and_duplicates(self):
        self.assertEqual(self.load(b'\xef\xbb\xbfa.com\r\n\r\n# no\r\n b.com \r\na.com'), ['a.com', 'b.com'])

    def test_missing_or_undecodable_file(self):
        self.assertEqual(self.load(None), [])
        self.assertEqual(self.load(b'\xff\xfe\x00'), [])


class ParseTargetTest(unittest.TestCase):
    def test_valid(self):
        for url, expected in {
            'https://a.com/x': ('a.com', 443),
            'a.com': ('a.com', 443),
            'a.com:8443': ('a.com', 8443),
            'https://[::1]:444': ('::1', 444),
        }.items():
            self.assertEqual(main.parse_target(url), expected)

    def test_invalid(self):
        for url in ('https://', 'a.com:port', 'a.com:99999'):
            with self.assertRaises(ValueError):
                main.parse_target(url)


@patch('main.time.sleep')
@patch('main.ssl.create_default_context')
@patch('main.socket.create_connection')
class CheckTest(unittest.TestCase):
    def setUp(self):
        patcher = patch('main.is_revoked', return_value=False)
        self.is_revoked = patcher.start()
        self.addCleanup(patcher.stop)

    def test_revocation(self, connect, context, sleep):
        self.set_expiry(context, 90)
        self.is_revoked.return_value = True
        self.assertEqual(main.check_ssl_certificate('a.com'), 'certificado revocado')
        self.is_revoked.return_value = None
        self.assertIsNone(main.check_ssl_certificate('a.com'))
        self.is_revoked.side_effect = TimeoutError('slow')
        self.assertIsNone(main.check_ssl_certificate('a.com'))

    def set_expiry(self, context, days):
        # One extra minute so the time the test takes doesn't change the day count
        expires = time.gmtime(time.time() + days * 86400 + 60)
        sock = context.return_value.wrap_socket.return_value.__enter__.return_value
        sock.getpeercert.return_value = {'notAfter': time.strftime('%b %d %H:%M:%S %Y GMT', expires)}

    def test_expiry_warning(self, connect, context, sleep):
        self.set_expiry(context, main.EXPIRY_WARNING_DAYS)
        self.assertIsNone(main.check_ssl_certificate('a.com'))
        self.set_expiry(context, main.EXPIRY_WARNING_DAYS - 1)
        self.assertIn('días restantes: 29', main.check_ssl_certificate('a.com'))
        self.set_expiry(context, 0)
        self.assertIn('días restantes: 0', main.check_ssl_certificate('a.com'))

    def test_recovers_from_transient_failure(self, connect, context, sleep):
        self.set_expiry(context, 90)
        connect.side_effect = [TimeoutError('slow'), MagicMock()]
        self.assertIsNone(main.check_ssl_certificate('a.com'))

    def test_reports_unreachable_after_all_attempts(self, connect, context, sleep):
        connect.side_effect = ConnectionRefusedError('refused')
        self.assertIn('no se pudo verificar', main.check_ssl_certificate('a.com'))
        self.assertEqual(connect.call_count, main.ATTEMPTS)

    def test_bad_certificate_is_not_retried(self, connect, context, sleep):
        error = ssl.SSLCertVerificationError('bad')
        error.verify_message = 'certificate has expired'
        context.return_value.wrap_socket.side_effect = error
        self.assertIn('certificate has expired', main.check_ssl_certificate('a.com'))
        self.assertEqual(connect.call_count, 1)

    def test_invalid_url_does_not_connect(self, connect, context, sleep):
        self.assertIn('URL no válida', main.check_ssl_certificate('a.com:port'))
        connect.assert_not_called()


class RevocationTest(unittest.TestCase):
    NOW = datetime.now(timezone.utc)

    def make_cert(self, name, key, issuer_name, issuer_key, *extensions):
        def x509_name(text):
            return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])
        builder = (x509.CertificateBuilder()
                   .subject_name(x509_name(name)).issuer_name(x509_name(issuer_name))
                   .public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(self.NOW - timedelta(days=1))
                   .not_valid_after(self.NOW + timedelta(days=90)))
        for extension in extensions:
            builder = builder.add_extension(extension, critical=False)
        return builder.sign(issuer_key, hashes.SHA256())

    def setUp(self):
        self.ca_key, self.key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
        self.ca = self.make_cert('ca', self.ca_key, 'ca', self.ca_key)
        self.cert = self.make_cert('a.com', self.key, 'ca', self.ca_key, x509.AuthorityInformationAccess([
            x509.AccessDescription(method, x509.UniformResourceIdentifier(url)) for method, url in (
                (AuthorityInformationAccessOID.OCSP, 'http://ca.test/ocsp'),
                (AuthorityInformationAccessOID.CA_ISSUERS, 'http://ca.test/ca'))]))

    def check(self, status=ocsp.OCSPCertStatus.GOOD, cert=None, signer=None, key=None,
              age=0, encoding=serialization.Encoding.DER):
        revoked = status == ocsp.OCSPCertStatus.REVOKED
        update = self.NOW - timedelta(days=age)
        builder = ocsp.OCSPResponseBuilder().add_response(
            cert or self.cert, self.ca, hashes.SHA1(), status, update, update + timedelta(days=1),
            update if revoked else None, None,
        ).responder_id(ocsp.OCSPResponderEncoding.HASH, signer or self.ca)
        if signer:
            builder = builder.certificates([signer])
        response = builder.sign(key or self.ca_key, hashes.SHA256())
        replies = [self.ca.public_bytes(encoding), response.public_bytes(serialization.Encoding.DER)]
        with patch('main.fetch', side_effect=replies):
            return main.is_revoked(self.cert.public_bytes(serialization.Encoding.DER))

    def test_status(self):
        self.assertIs(self.check(), False)
        self.assertIs(self.check(encoding=serialization.Encoding.PEM), False)
        self.assertIs(self.check(ocsp.OCSPCertStatus.REVOKED), True)
        with self.assertRaisesRegex(ValueError, 'unknown'):
            self.check(ocsp.OCSPCertStatus.UNKNOWN)

    def test_delegated_responder(self):
        usage = x509.ExtendedKeyUsage([ExtendedKeyUsageOID.OCSP_SIGNING])
        signer = self.make_cert('ocsp', self.key, 'ca', self.ca_key, usage)
        self.assertIs(self.check(ocsp.OCSPCertStatus.REVOKED, signer=signer, key=self.key), True)
        usage = x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH])
        signer = self.make_cert('web', self.key, 'ca', self.ca_key, usage)
        with self.assertRaisesRegex(ValueError, 'not authorized'):
            self.check(signer=signer, key=self.key)

    def test_untrustworthy_responses(self):
        with self.assertRaises(Exception):
            self.check(key=self.key)
        with self.assertRaisesRegex(ValueError, 'outdated'):
            self.check(age=5)
        with self.assertRaisesRegex(ValueError, 'another certificate'):
            self.check(cert=self.make_cert('b.com', self.key, 'ca', self.ca_key))

    def test_no_ocsp(self):
        self.assertIsNone(main.is_revoked(self.ca.public_bytes(serialization.Encoding.DER)))

    def test_fetch_rejects_local_files(self):
        with self.assertRaises(ValueError):
            main.fetch('file:///etc/passwd')


@patch('main.smtplib.SMTP')
class EmailTest(unittest.TestCase):
    def send(self, env=SMTP_ENV):
        with patch.dict(os.environ, env, clear=True):
            return main.send_notification_email(['b@test'], {'a.com': 'certificado inválido'})

    def test_sent(self, smtp):
        smtp.return_value.__enter__.return_value.sendmail.return_value = {}
        self.assertTrue(self.send())

    def test_not_configured(self, smtp):
        self.assertFalse(self.send({}))
        smtp.assert_not_called()

    def test_failures(self, smtp):
        server = smtp.return_value.__enter__.return_value
        server.sendmail.return_value = {'b@test': (550, b'no')}
        self.assertFalse(self.send())
        server.login.side_effect = smtplib.SMTPAuthenticationError(535, b'no')
        self.assertFalse(self.send())
        self.assertFalse(self.send({**SMTP_ENV, 'SMTP_PORT': 'abc'}))


class MainTest(unittest.TestCase):
    def run_main(self, urls, emails, problem, sent=True):
        files = {'websites.txt': urls, 'emails.txt': emails}
        with patch('main.load_lines', side_effect=files.get), \
                patch('main.check_ssl_certificate', return_value=problem), \
                patch('main.send_notification_email', return_value=sent) as send:
            return main.main(), send.called

    def test_exit_codes(self):
        self.assertEqual(self.run_main([], ['e'], None), (1, False))
        self.assertEqual(self.run_main(['u'], [], None), (0, False))
        self.assertEqual(self.run_main(['u'], [], 'bad'), (1, False))
        self.assertEqual(self.run_main(['u'], ['e'], 'bad'), (0, True))
        self.assertEqual(self.run_main(['u'], ['e'], 'bad', sent=False), (1, True))


if __name__ == '__main__':
    logging.disable(logging.CRITICAL)
    unittest.main()
