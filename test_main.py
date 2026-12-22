import logging
import os
import smtplib
import ssl
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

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
