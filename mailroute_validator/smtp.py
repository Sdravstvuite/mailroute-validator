"""Opt-in bounded SMTP envelope diagnostics; never transfers message data."""
import ipaddress
import re
import smtplib
import socket
import time
from urllib.parse import urlsplit
from . import dns

def result(status, detail='', code='', stage='', reason=''):
    text = reply_text(detail)
    enhanced = re.search(r'(?<![\d.])([245]\.\d{1,3}\.\d{1,3})(?![\d.])', text)
    return {'mailbox_status': status, 'smtp_code': code, 'smtp_stage': stage,
            'smtp_reason': reason, 'enhanced_status': enhanced.group(1) if enhanced and stage and code else '',
            'detail': text}


def reply_text(reply):
    text = reply.decode('utf-8', 'replace') if isinstance(reply, bytes) else str(reply)
    return ' '.join(text.split())[:500]


def classify_failure(code, reply, stage):
    text = reply_text(reply)
    lower = text.lower()
    if ('spamhaus' in lower or 'barracuda' in lower or 'blocklist' in lower
            or 'blacklist' in lower or 'blocked using' in lower):
        reason = 'sender_ip_blocklisted'
    elif ('cannot find your hostname' in lower or 'reverse dns' in lower
          or 'reverse lookup' in lower or 'ptr record' in lower):
        reason = 'sender_reverse_dns'
    elif ('helo' in lower or 'ehlo' in lower or 'fully-qualified hostname' in lower):
        reason = 'sender_helo_rejected'
    elif 'relay access denied' in lower or 'relaying denied' in lower:
        reason = 'relay_denied'
    elif re.search(r'(?<!\d)[45]\.7\.\d+(?!\d)', text) or 'policy' in lower:
        reason = 'sender_or_policy_rejected'
    elif 400 <= code < 500:
        reason = 'temporary_failure'
    else:
        reason = {'greeting': 'greeting_rejected', 'ehlo': 'greeting_identity_rejected',
                  'helo': 'greeting_identity_rejected', 'mail': 'envelope_sender_rejected',
                  'rcpt': 'recipient_status_unknown'}.get(stage, 'protocol_failure')
    return result('smtp_unknown', text, code, stage, reason)


def classify_rcpt(code, reply):
    text = reply_text(reply)
    if code in (250, 251):
        return result('smtp_accepted_unconfirmed', text, code, 'rcpt',
                      'recipient_forwarded' if code == 251 else 'recipient_accepted')
    if code == 252:
        return result('smtp_unknown', text, code, 'rcpt', 'recipient_not_verifiable')
    # Generic 550 often means reputation, policy, SPF, or sender refusal.
    # Only an explicit permanent recipient-not-found response is evidence.
    failure = classify_failure(code, text, 'rcpt')
    if failure['smtp_reason'] != 'recipient_status_unknown':
        return failure
    if 500 <= code < 600 and (re.search(r'(?<!\d)5\.1\.1(?!\d)', text) or
            re.search(r'\b(?:unknown user|user unknown|no such user|unknown recipient|recipient unknown|recipient not found|invalid mailbox|mailbox does not exist|no such mailbox)\b', text, re.I)):
        return result('smtp_recipient_rejected', text, code, 'rcpt', 'recipient_not_found')
    return failure


def public_mx(host):
    host = host.rstrip('.').lower()
    if not dns.email_domain('check@' + host):
        raise ValueError('Invalid MX hostname')
    addresses = {info[4][0] for info in socket.getaddrinfo(host, 25, type=socket.SOCK_STREAM)}
    if not addresses or any(not ipaddress.ip_address(addr).is_global for addr in addresses):
        raise ValueError('Non-public or unresolved MX; no probe')
    return sorted(addresses)[0]


def local_helo(client):
    # RFC 5321: an address literal is appropriate if a meaningful FQDN
    # is unavailable. Use our actual socket address, not a guessed identity.
    address = ipaddress.ip_address(client.sock.getsockname()[0].split('%')[0])
    return f'[IPv6:{address}]' if address.version == 6 else f'[{address}]'


def smtp_probe(email, mx, timeout=8):
    # Resolve first and connect only to a verified public address. Never
    # authenticate, submit DATA, probe random recipients, or retry a refusal.
    client = None
    stage = 'resolve'
    try:
        domain = dns.email_domain(email)
        if not domain:
            return result('invalid_syntax', reason='invalid_email_syntax')
        email = email.strip().rsplit('@', 1)[0] + '@' + domain
        address = public_mx(mx)
        stage = 'greeting'
        client = smtplib.SMTP(timeout=timeout, local_hostname='localhost')
        code, reply = client.connect(address, 25)
        if code != 220:
            return classify_failure(code, reply, stage)
        stage = 'ehlo'
        identity = local_helo(client)
        client.local_hostname = identity
        code, reply = client.ehlo(identity)
        # HELO fallback is only for an unsupported command, not a policy refusal.
        if code in (500, 502, 504) and classify_failure(code, reply, stage)['smtp_reason'] == 'greeting_identity_rejected':
            stage = 'helo'
            code, reply = client.helo(identity)
        if code != 250:
            return classify_failure(code, reply, stage)
        stage = 'mail'
        code, reply = client.mail('')  # Null reverse path; no impersonation.
        if code != 250:
            return classify_failure(code, reply, stage)
        stage = 'rcpt'
        code, reply = client.rcpt(email)
        return classify_rcpt(code, reply)
    except smtplib.SMTPResponseException as exc:
        return classify_failure(exc.smtp_code, exc.smtp_error, stage)
    except (OSError, ValueError, smtplib.SMTPException) as exc:
        detail = f'{type(exc).__name__}: {exc}'
        lower = detail.lower()
        if isinstance(exc, PermissionError) or 'winerror 10013' in lower or 'access is denied' in lower:
            reason = 'network_access_denied'
        elif isinstance(exc, socket.gaierror):
            reason = 'dns_resolution_failed'
        elif isinstance(exc, TimeoutError) or 'timed out' in lower:
            reason = 'timeout'
        elif stage == 'resolve' and isinstance(exc, ValueError):
            reason = 'unsafe_or_invalid_mx'
        else:
            reason = 'connection_or_protocol_error'
        return result('smtp_unknown', detail, stage=stage, reason=reason)
    finally:
        if client is not None:
            try:
                client.close()  # No DATA or message submission.
            except OSError:
                pass


def is_source_url(source):
    try:
        url = urlsplit(source)
        return url.scheme in ('http', 'https') and bool(url.hostname)
    except ValueError:
        return False


def usable_cache(item, smtp):
    if not dns.fresh(item, time.time()):
        return False
    # Older caches list MX hosts alphabetically rather than by priority.
    if smtp and item.get('status') == 'mx_present' and len(item.get('mx', [])) > 1:
        return len(item.get('mx_preferences', {})) == len(item['mx'])
    return True

