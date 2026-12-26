"""Run with: python3 -m unittest discover tests"""
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import siem_server as s

IP = '8.8.8.8'
LOCAL = {'Host': 'localhost:5555'}


def row(lport, rport, status='ESTABLISHED', ip=IP):
    return {'local_ip': '192.168.0.2', 'local_port': lport, 'remote_ip': ip,
            'remote_port': rport, 'status': status, 'pid': 1, 'process': 'x'}


def listen(port):
    return row(port, 0, 'LISTEN', '')


class Detection(unittest.TestCase):
    def setUp(self):
        s._known_conns = set()
        s._new_conns.clear()
        s.blocked_ips.clear()

    def test_steady_connections_stay_low(self):
        rows = [row(50000 + i, 443) for i in range(8)]
        for _ in range(200):
            levels = s._analyze(rows)
        self.assertEqual(set(levels), {'LOW'})

    def test_single_syn_sent_is_normal(self):
        self.assertEqual(s._analyze([row(1, 443, 'SYN_SENT')]), ['NONE'])

    def test_inbound_scan(self):
        rows = [listen(20 + i) for i in range(12)] + [row(20 + i, 40000) for i in range(12)]
        self.assertEqual(s._analyze(rows)[-1], 'HIGH')

    def test_outbound_scan(self):
        self.assertEqual(s._analyze([row(50000 + i, 100 + i) for i in range(12)])[-1], 'HIGH')

    def test_many_clients_on_one_port_is_not_a_scan(self):
        rows = [listen(443)] + [row(443, 40000 + i) for i in range(12)]
        self.assertEqual(s._analyze(rows)[-1], 'LOW')

    def test_flood(self):
        self.assertEqual(s._analyze([row(1000 + i, 443) for i in range(151)])[-1], 'HIGH')

    def test_suspicious_port(self):
        self.assertEqual(s._analyze([row(5, 4444)]), ['MEDIUM'])


class AuthLog(unittest.TestCase):
    def test_usernames(self):
        text = '\n'.join([
            'sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2',
            'sshd[1]: Failed password for invalid user admin1 from 1.2.3.4 port 22 ssh2',
            'sshd[1]: Invalid user admin1 from 1.2.3.4 port 22',
            'sshd[1]: Invalid user x from 9.9.9.9 port 1 from 5.6.7.8 port 22',
        ])
        self.assertEqual(s._count_auth_failures(text), {'1.2.3.4': 2, '5.6.7.8': 1})


class Dns(unittest.TestCase):
    def test_async_result_is_cached(self):
        s._dns_cache.clear()
        with mock.patch.object(s, '_resolve', return_value='dns.google'):
            s._async_resolve(IP)
            time.sleep(0.3)
        self.assertEqual(s._dns_cache[IP][0], 'dns.google')


class Http(unittest.TestCase):
    def setUp(self):
        self.c = s.app.test_client()
        s.blocked_ips.clear()
        s._BLOCK_FILE = os.path.join(tempfile.mkdtemp(), 'b.json')

    def test_only_local_pages_allowed(self):
        poll = '/socket.io/?EIO=4&transport=polling'
        self.assertEqual(self.c.get(poll, headers=LOCAL).status_code, 200)
        for h in ({**LOCAL, 'Origin': 'https://evil.example'}, {'Host': 'evil.example:5555'},
                  {**LOCAL, 'Sec-Fetch-Site': 'cross-site'}):
            self.assertEqual(self.c.get(poll, headers=h).status_code, 403, h)
            self.assertEqual(self.c.get('/api/events', headers=h).status_code, 403, h)

    def test_source_files_not_served(self):
        self.assertEqual(self.c.get('/vendor/chart.umd.js', headers=LOCAL).status_code, 200)
        self.assertEqual(self.c.get('/vendor/../siem_server.py', headers=LOCAL).status_code, 404)

    def test_failed_block_is_not_reported_as_blocked(self):
        with mock.patch.object(s, '_apply_firewall', return_value=False):
            r = self.c.post('/api/block', json={'ip': IP}, headers=LOCAL)
        self.assertEqual(r.status_code, 500)
        self.assertNotIn(IP, s.blocked_ips)

    def test_block_unblock_and_reload(self):
        with mock.patch.object(s, '_apply_firewall', return_value=True):
            self.c.post('/api/block', json={'ip': IP}, headers=LOCAL)
            s.blocked_ips.clear()
            s._load_blocked()
            self.assertEqual(s.blocked_ips, {IP})
            self.c.post('/api/unblock', json={'ip': IP}, headers=LOCAL)
        self.assertEqual(s.blocked_ips, set())

    def test_bad_addresses_rejected(self):
        with mock.patch.object(s, '_apply_firewall') as fw:
            for ip in ("1.1.1.1'; id", "fe80::1%';id;'", '127.0.0.1', '-h', '', None, 5):
                r = self.c.post('/api/block', json={'ip': ip}, headers=LOCAL)
                self.assertEqual(r.status_code, 400, ip)
            fw.assert_not_called()
        self.assertEqual(self.c.get('/api/investigate/-h', headers=LOCAL).status_code, 400)


if __name__ == '__main__':
    unittest.main()
