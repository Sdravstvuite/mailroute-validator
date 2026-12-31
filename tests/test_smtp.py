import argparse
import csv
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

from mailroute_validator import smtp as m


class MailboxTests(unittest.TestCase):
    def test_classification(self):
        self.assertEqual(m.classify_rcpt(250, b'OK')['mailbox_status'], 'smtp_accepted_unconfirmed')
        self.assertEqual(m.classify_rcpt(550, b'5.1.1 User unknown')['mailbox_status'], 'smtp_recipient_rejected')
        self.assertEqual(m.classify_rcpt(550, b'rejected: Unknown recipient')['mailbox_status'], 'smtp_recipient_rejected')
        self.assertEqual(m.classify_rcpt(550, b'Message was not accepted -- invalid mailbox')['mailbox_status'], 'smtp_recipient_rejected')
        for code, reply in [(550, b'5.7.1 Policy violation'), (451, b'Temporary failure'), (550, b'Rejected')]:
            self.assertEqual(m.classify_rcpt(code, reply)['mailbox_status'], 'smtp_unknown')
        self.assertEqual(m.classify_rcpt(252, b'Cannot verify user')['smtp_reason'], 'recipient_not_verifiable')
        self.assertEqual(m.classify_rcpt(251, b'User will be forwarded')['smtp_reason'], 'recipient_forwarded')
        self.assertEqual(m.classify_rcpt(450, b'4.1.1 User unknown')['smtp_reason'], 'temporary_failure')
        self.assertEqual(m.classify_rcpt(550, b'5.7.1 Unknown recipient')['smtp_reason'], 'sender_or_policy_rejected')
        self.assertEqual(m.classify_rcpt(550, b'5.1.1 User unknown')['enhanced_status'], '5.1.1')

    @patch.object(m, 'public_mx', return_value='8.8.8.8')
    @patch.object(m.smtplib, 'SMTP')
    def test_no_message_submission(self, factory, resolve):
        client = factory.return_value
        client.connect.return_value = (220, b'OK')
        client.sock.getsockname.return_value = ('192.0.2.10', 12345)
        client.ehlo.return_value = (250, b'OK')
        client.mail.return_value = (250, b'OK')
        client.rcpt.return_value = (250, b'OK')
        self.assertEqual(m.smtp_probe('hr@example.com', 'mx.example.com')['mailbox_status'], 'smtp_accepted_unconfirmed')
        client.mail.assert_called_once_with('')
        client.ehlo.assert_called_once_with('[192.0.2.10]')
        client.rcpt.assert_called_once_with('hr@example.com')
        client.data.assert_not_called()
        client.sendmail.assert_not_called()
        client.send_message.assert_not_called()
        client.close.assert_called_once()

    @patch.object(m, 'public_mx', return_value='8.8.8.8')
    @patch.object(m.smtplib, 'SMTP')
    def test_stage_and_policy_handling(self, factory, resolve):
        client = factory.return_value
        client.connect.return_value = (550, b'5.7.1 blocked using Spamhaus')
        status = m.smtp_probe('hr@example.com', 'mx.example.com')
        self.assertEqual((status['smtp_stage'], status['smtp_reason']), ('greeting', 'sender_ip_blocklisted'))
        client.ehlo.assert_not_called()
        client.connect.return_value = (220, b'OK')
        client.sock.getsockname.return_value = ('2001:db8::1', 12345, 0, 0)
        client.ehlo.return_value = (550, b'5.7.1 Policy rejection')
        status = m.smtp_probe('hr@example.com', 'mx.example.com')
        self.assertEqual(status['smtp_stage'], 'ehlo')
        client.ehlo.assert_called_once_with('[IPv6:2001:db8::1]')
        client.helo.assert_not_called()
        client.mail.assert_not_called()
        client.ehlo.return_value = (250, b'OK')
        client.mail.return_value = (550, b'5.1.1 Sender unknown')
        status = m.smtp_probe('hr@example.com', 'mx.example.com')
        self.assertEqual((status['smtp_stage'], status['mailbox_status']), ('mail', 'smtp_unknown'))
        client.rcpt.assert_not_called()

    @patch.object(m, 'public_mx', return_value='8.8.8.8')
    @patch.object(m.smtplib, 'SMTP')
    def test_helo_unsupported_fallback_and_idna(self, factory, resolve):
        client = factory.return_value
        client.connect.return_value = (220, b'OK')
        client.sock.getsockname.return_value = ('192.0.2.10', 12345)
        client.ehlo.return_value = (502, b'Command not implemented')
        client.helo.return_value = (250, b'OK')
        client.mail.return_value = (250, b'OK')
        client.rcpt.return_value = (550, b'5.1.1 User unknown')
        status = m.smtp_probe('jobs@пример.рф', 'mx.example.com')
        self.assertEqual(status['mailbox_status'], 'smtp_recipient_rejected')
        client.helo.assert_called_once_with('[192.0.2.10]')
        client.rcpt.assert_called_once_with('jobs@xn--e1afmkfd.xn--p1ai')
        client.data.assert_not_called()

    @patch.object(m.socket, 'getaddrinfo', return_value=[(2, 1, 6, '', ('127.0.0.1', 25))])
    def test_private_mx_blocked(self, resolve):
        with self.assertRaises(ValueError):
            m.public_mx('mx.example.com')

if __name__ == '__main__':
    unittest.main()
