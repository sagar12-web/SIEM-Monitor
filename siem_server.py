#!/usr/bin/env python3
"""
Local SIEM - Blue Team Security Monitor for macOS (Apple Silicon)
Monitors CPU, GPU, RAM, Network connections, detects threats, and manages IP blocking.
"""

import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import threading
import time
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import psutil
from flask import Flask, send_file, jsonify, request
from flask_socketio import SocketIO, emit

_HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 5555
_ALLOWED_HOSTS = {f'localhost:{PORT}', f'127.0.0.1:{PORT}'}
_ALLOWED_ORIGINS = [f'http://{h}' for h in sorted(_ALLOWED_HOSTS)]

app = Flask(__name__, static_folder=os.path.join(_HERE, 'vendor'), static_url_path='/vendor')
app.config['SECRET_KEY'] = secrets.token_hex(32)
socketio = SocketIO(app, cors_allowed_origins=_ALLOWED_ORIGINS, async_mode='threading')


class _LocalOnly:
    """Refuse requests that other websites make to the dashboard.

    Listening on 127.0.0.1 is not enough: any page open in the browser can send
    requests to localhost. This wraps the whole app, Socket.IO included.
    """
    def __init__(self, wsgi_app):
        self.wsgi_app = wsgi_app

    def __call__(self, environ, start_response):
        # An unknown Host means DNS rebinding; an unknown Origin is another site.
        origin = environ.get('HTTP_ORIGIN')
        ok = (environ.get('HTTP_HOST', '').lower() in _ALLOWED_HOSTS
              and (origin is None or origin in _ALLOWED_ORIGINS))
        # Following a link to the dashboard itself is fine; API calls are not.
        if environ.get('PATH_INFO', '/') != '/' and \
                environ.get('HTTP_SEC_FETCH_SITE') in ('cross-site', 'same-site'):
            ok = False
        if not ok:
            start_response('403 Forbidden', [('Content-Type', 'text/plain')])
            return [b'Forbidden']
        return self.wsgi_app(environ, start_response)


app.wsgi_app = _LocalOnly(app.wsgi_app)


@app.after_request
def _security_headers(resp):
    resp.headers['Content-Security-Policy'] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        f"connect-src 'self' ws://localhost:{PORT} ws://127.0.0.1:{PORT}; "
        "frame-ancestors 'none'")
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    return resp

# ─── Global State ─────────────────────────────────────────────────────────────

blocked_ips: set = set()
threat_events: deque = deque(maxlen=1000)
event_id_counter = 0

# Manually added server/disk paths
_custom_disk_paths: list = []   # list of {'label': str, 'path': str}
# System disks removed by user (persists until server restarts)
_removed_system_disks: set = set()  # set of device strings e.g. 'disk3s1s1'

# Per-IP tracking for threat detection. Each connection is recorded once, when it
# first appears, so a long-lived connection does not count again on every poll.
_detect_lock = threading.Lock()
_known_conns: set = set()            # connections present in the last snapshot
_new_conns: dict = defaultdict(list) # ip -> [(timestamp, direction, service port)]
_last_alert: dict = {}               # (ip, threat) -> time of last alert
ALERT_COOLDOWN = 300                 # seconds before repeating the same alert

SCAN_PORTS     = 10    # different service ports for one IP within 60 s
RATE_LIMIT     = 150   # new connections for one IP within 60 s
SYN_SENT_LIMIT = 10    # unanswered outbound attempts to one IP at the same time

# Network I/O history for real-time chart (60 data points = ~60 seconds)
net_history = {
    'sent':   deque(maxlen=60),
    'recv':   deque(maxlen=60),
    'labels': deque(maxlen=60),
}
_net_baseline = {'bytes_sent': 0, 'bytes_recv': 0, 'ts': 0.0}

# ─── Threat Knowledge Base ────────────────────────────────────────────────────

# Ports associated with common RATs, shells, C2 frameworks, or unusual inbound
SUSPICIOUS_PORTS = {
    4444, 4445, 4446,       # Metasploit default
    1234, 31337,            # classic hacker ports
    12345, 54321,           # common backdoor defaults
    6666, 6667, 6668, 6669, # IRC/botnet C2
    9001, 9030,             # Tor
    8443, 8888, 9090,       # common proxy/C2 web ports
    23,                     # Telnet
    513, 514,               # rlogin / rsh
    135, 137, 138, 139,     # NetBIOS (unusual on Mac)
    1433, 3306, 5432, 27017, 6379,  # DBs - outbound is very suspicious
    5900, 5901,             # VNC
    3389,                   # RDP
}

# Web ports to watch for "active websites"
WEB_PORTS = {80, 443, 8080, 8443, 8000, 3000, 4000}

# ─── DNS Resolution Cache ─────────────────────────────────────────────────────

# ip -> (hostname, resolved_at)
_dns_cache: dict = {}
_dns_lock = threading.Lock()
_dns_pending: set = set()
_dns_executor = ThreadPoolExecutor(max_workers=8, thread_name_prefix='dns')

# ip -> {host, ip, port, process, pid, first_seen, last_seen, count, threat}
active_sites: dict = {}

def _resolve(ip: str) -> str:
    """Reverse DNS lookup with 2s timeout. Returns hostname or the IP itself."""
    try:
        result = socket.gethostbyaddr(ip)
        return result[0]
    except Exception:
        return ip

def get_hostname(ip: str) -> str:
    """Return cached hostname for ip, triggering async lookup if not cached."""
    if not ip or _is_loopback(ip) or _is_private(ip):
        return ip
    with _dns_lock:
        entry = _dns_cache.get(ip)
        if entry:
            host, ts = entry
            # Re-resolve after 10 minutes
            if time.time() - ts < 600:
                return host
    # Blocking resolve (called from thread pool worker, so OK)
    host = _resolve(ip)
    with _dns_lock:
        _dns_cache[ip] = (host, time.time())
        _dns_pending.discard(ip)
    return host

def _async_resolve(ip: str):
    """Submit a non-blocking DNS resolution for an IP."""
    with _dns_lock:
        entry = _dns_cache.get(ip)
        if ip in _dns_pending or (entry and time.time() - entry[1] < 600):
            return
        _dns_pending.add(ip)
    _dns_executor.submit(get_hostname, ip)

# ─── Helpers ─────────────────────────────────────────────────────────────────

def _is_private(ip: str) -> bool:
    if not ip or ip == '*':
        return True
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private or addr.is_link_local or addr.is_loopback
    except ValueError:
        return True  # treat unparseable as local/safe

def _is_loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False

def _clean_ip(value) -> str:
    """Return a normalised IP address, or '' if value is not one."""
    value = value.strip() if isinstance(value, str) else ''
    if '%' in value:   # IPv6 zone ids may hold any text, so never pass them on
        return ''
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return ''

def _parse_addr(s: str):
    """Parse 'ip:port' or '[ipv6]:port' → (ip_str, port_int)."""
    s = s.strip()
    if s.startswith('['):
        m = re.match(r'\[([^\]]+)\]:(\d+)', s)
        if m:
            return m.group(1), int(m.group(2))
    elif ':' in s:
        parts = s.rsplit(':', 1)
        try:
            return parts[0], int(parts[1])
        except ValueError:
            pass
    return s, 0

def _get_lsof_connections() -> list:
    """Parse lsof -i TCP to get all TCP connections including Chrome/sandboxed apps."""
    rows = []
    try:
        result = subprocess.run(
            ['lsof', '-i', 'TCP', '-n', '-P'],
            capture_output=True, text=True, timeout=8
        )
        for line in result.stdout.splitlines()[1:]:
            parts = line.split(None, 9)
            if len(parts) < 9:
                continue
            command     = parts[0]
            pid_str     = parts[1]
            addr_part   = parts[8].strip() if len(parts) > 8 else ''
            status_part = parts[9].strip() if len(parts) > 9 else ''

            # Status is in a separate column: "(ESTABLISHED)" / "(LISTEN)" etc.
            state_m = re.search(r'\((\w+)\)', status_part)
            status  = state_m.group(1) if state_m else 'N/A'

            if '->' in addr_part:
                local_s, remote_s = addr_part.split('->', 1)
                local_ip,  local_port  = _parse_addr(local_s)
                remote_ip, remote_port = _parse_addr(remote_s)
            else:
                local_ip, local_port = _parse_addr(addr_part)
                remote_ip, remote_port = '', 0

            try:
                pid = int(pid_str)
            except ValueError:
                pid = 0

            rows.append({
                'local_ip':    local_ip,
                'local_port':  local_port,
                'remote_ip':   remote_ip,
                'remote_port': remote_port,
                'status':      status,
                'pid':         pid,
                'process':     command,
            })
    except Exception:
        pass
    return rows

def _fmt_bytes(n: int) -> str:
    for unit in ('B', 'KB', 'MB', 'GB', 'TB'):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"

def add_event(severity: str, event_type: str, source_ip: str, description: str, action: str = ''):
    global event_id_counter
    event_id_counter += 1
    evt = {
        'id':          event_id_counter,
        'timestamp':   datetime.now().strftime('%H:%M:%S'),
        'date':        datetime.now().strftime('%Y-%m-%d'),
        'severity':    severity,
        'type':        event_type,
        'source_ip':   source_ip or 'N/A',
        'description': description,
        'action':      action,
    }
    threat_events.appendleft(evt)
    socketio.emit('new_event', evt, namespace='/')
    return evt

# ─── System Metrics ───────────────────────────────────────────────────────────

def get_cpu_metrics() -> dict:
    freq = psutil.cpu_freq()
    # psutil reports GHz instead of MHz on some Apple Silicon versions
    scale = 1000 if freq and 0 < freq.current < 100 else 1
    load = os.getloadavg() if hasattr(os, 'getloadavg') else (0, 0, 0)
    return {
        'percent':     psutil.cpu_percent(interval=None),
        'per_core':    psutil.cpu_percent(percpu=True),
        'count':       psutil.cpu_count(logical=False),
        'logical':     psutil.cpu_count(logical=True),
        'freq_mhz':    round(freq.current * scale) if freq else 0,
        'freq_max':    round(freq.max * scale) if freq else 0,
        'load_1':      round(load[0], 2),
        'load_5':      round(load[1], 2),
        'load_15':     round(load[2], 2),
    }

def get_memory_metrics() -> dict:
    vm   = psutil.virtual_memory()
    swap = psutil.swap_memory()
    return {
        'total':        vm.total,
        'used':         vm.used,
        'available':    vm.available,
        'percent':      vm.percent,
        'total_fmt':    _fmt_bytes(vm.total),
        'used_fmt':     _fmt_bytes(vm.used),
        'free_fmt':     _fmt_bytes(vm.available),
        'swap_total':   swap.total,
        'swap_used':    swap.used,
        'swap_percent': swap.percent,
    }

def get_disk_metrics() -> dict:
    io = psutil.disk_io_counters()
    parts = []
    for p in psutil.disk_partitions():
        dev = p.device.split('/')[-1]
        if dev in _removed_system_disks:
            continue
        try:
            u = psutil.disk_usage(p.mountpoint)
            parts.append({
                'device':     dev,
                'mountpoint': p.mountpoint,
                'label':      dev,
                'total':      _fmt_bytes(u.total),
                'used':       _fmt_bytes(u.used),
                'percent':    u.percent,
                'custom':     False,
            })
        except Exception:
            pass
    # Include manually added server/disk paths
    for entry in _custom_disk_paths:
        try:
            u = psutil.disk_usage(entry['path'])
            parts.append({
                'device':     entry['path'],
                'mountpoint': entry['path'],
                'label':      entry['label'],
                'total':      _fmt_bytes(u.total),
                'used':       _fmt_bytes(u.used),
                'percent':    u.percent,
                'custom':     True,
            })
        except Exception:
            parts.append({
                'device':     entry['path'],
                'mountpoint': entry['path'],
                'label':      entry['label'],
                'total':      'N/A',
                'used':       'N/A',
                'percent':    0,
                'custom':     True,
                'error':      'Path unavailable',
            })
    # Custom entries first, then auto-detected (max 4 auto to leave room)
    custom = [p for p in parts if p['custom']]
    auto   = [p for p in parts if not p['custom']][:max(4, 8 - len(custom))]
    return {
        'read_bytes':  io.read_bytes if io else 0,
        'write_bytes': io.write_bytes if io else 0,
        'partitions':  custom + auto,
    }

def get_gpu_metrics() -> dict:
    """macOS GPU info via ioreg / system_profiler (no sudo needed)."""
    info = {'name': 'Unknown GPU', 'vram': 'N/A', 'activity': 'N/A', 'vendor': 'N/A'}
    try:
        result = subprocess.run(
            ['system_profiler', 'SPDisplaysDataType', '-json'],
            capture_output=True, text=True, timeout=5
        )
        data = json.loads(result.stdout)
        for item in data.get('SPDisplaysDataType', []):
            info['name']   = item.get('sppci_model', item.get('_name', 'Unknown'))
            info['vendor'] = item.get('sppci_vendor', 'N/A')
            info['vram']   = item.get('spdisplays_vram',
                             item.get('spdisplays_vram_shared', 'N/A'))
            break
    except Exception:
        pass
    # Try ioreg for real-time utilisation (Apple GPU)
    try:
        result = subprocess.run(
            ['ioreg', '-r', '-d', '1', '-w', '0', '-c', 'AGXAccelerator'],
            capture_output=True, text=True, timeout=3
        )
        m = re.search(r'"Device Utilization %"\s*=\s*(\d+)', result.stdout)
        if m:
            info['activity'] = m.group(1) + '%'
    except Exception:
        pass
    return info

def get_network_io() -> dict:
    """Returns per-second KB/s and updates rolling history."""
    counters = psutil.net_io_counters()
    now = time.time()
    elapsed = now - _net_baseline['ts'] if _net_baseline['ts'] else 1.0

    sent_rate = max(0, (counters.bytes_sent - _net_baseline['bytes_sent']) / elapsed)
    recv_rate = max(0, (counters.bytes_recv - _net_baseline['bytes_recv']) / elapsed)

    _net_baseline['bytes_sent'] = counters.bytes_sent
    _net_baseline['bytes_recv'] = counters.bytes_recv
    _net_baseline['ts']         = now

    label = datetime.now().strftime('%H:%M:%S')
    net_history['sent'].append(round(sent_rate / 1024, 1))
    net_history['recv'].append(round(recv_rate / 1024, 1))
    net_history['labels'].append(label)

    return {
        'sent_kbps':    round(sent_rate / 1024, 1),
        'recv_kbps':    round(recv_rate / 1024, 1),
        'total_sent':   _fmt_bytes(counters.bytes_sent),
        'total_recv':   _fmt_bytes(counters.bytes_recv),
        'packets_sent': counters.packets_sent,
        'packets_recv': counters.packets_recv,
        'errors_in':    counters.errin,
        'errors_out':   counters.errout,
        'history': {
            'sent':   list(net_history['sent']),
            'recv':   list(net_history['recv']),
            'labels': list(net_history['labels']),
        },
    }

# ─── Network Connection Analysis ─────────────────────────────────────────────

def _analyze(rows: list) -> list:
    """Return a threat level for each lsof row."""
    global _known_conns
    now       = time.time()
    listening = {r['local_port'] for r in rows if r['status'] == 'LISTEN'}

    def inbound(r):
        return r['local_port'] in listening or r['status'] == 'SYN_RCVD'

    def service_port(r):
        # The other end's port is random on inbound connections, so use ours.
        return r['local_port'] if inbound(r) else r['remote_port']

    external = [r for r in rows if r['remote_ip'] and not _is_private(r['remote_ip'])]

    with _detect_lock:
        current = {(r['remote_ip'], r['remote_port'], r['local_port']): r for r in external}
        for key, r in current.items():
            if key not in _known_conns:
                direction = 'in' if inbound(r) else 'out'
                _new_conns[r['remote_ip']].append((now, direction, service_port(r)))
        _known_conns = set(current)
        for ip in list(_new_conns):
            _new_conns[ip] = [e for e in _new_conns[ip] if now - e[0] < 60]
            if not _new_conns[ip]:
                del _new_conns[ip]
        recent = {ip: list(events) for ip, events in _new_conns.items()}

    syn_sent = defaultdict(int)
    for r in external:
        if r['status'] == 'SYN_SENT':
            syn_sent[r['remote_ip']] += 1

    levels = []
    for r in rows:
        ip = r['remote_ip']
        if ip and ip in blocked_ips:
            levels.append('BLOCKED')
            continue
        if not ip or _is_private(ip):
            levels.append('NONE')
            continue

        events = recent.get(ip, [])
        ports  = {d: {p for _, dd, p in events if dd == d} for d in ('in', 'out')}
        suspicious_port = service_port(r) in SUSPICIOUS_PORTS
        strong = [
            max(len(ports['in']), len(ports['out'])) >= SCAN_PORTS,              # port scan
            len(events) > RATE_LIMIT,                                            # flood
            r['status'] == 'SYN_RCVD' or syn_sent[ip] >= SYN_SENT_LIMIT,         # half-open
        ]
        if sum(strong) + suspicious_port >= 2:
            levels.append('CRITICAL')
        elif any(strong):
            levels.append('HIGH')
        elif suspicious_port:
            levels.append('MEDIUM')
        else:
            levels.append('LOW' if r['status'] == 'ESTABLISHED' else 'NONE')
    return levels

def get_connections() -> list:
    conns = []
    rows  = [r for r in _get_lsof_connections() if r['local_ip']]
    for row, threat in zip(rows, _analyze(rows)):
        remote_ip   = row['remote_ip']
        remote_port = row['remote_port']

        # Trigger async DNS for external IPs
        if remote_ip and not _is_private(remote_ip):
            _async_resolve(remote_ip)

        with _dns_lock:
            cached   = _dns_cache.get(remote_ip)
            hostname = cached[0] if cached else (remote_ip or '')

        conns.append({
            'local':       f"{row['local_ip']}:{row['local_port']}",
            'remote':      f"{remote_ip}:{remote_port}" if remote_ip else '-',
            'remote_ip':   remote_ip,
            'remote_port': remote_port,
            'hostname':    hostname,
            'status':      row['status'],
            'pid':         row['pid'],
            'process':     row['process'],
            'threat':      threat,
            'private':     _is_private(remote_ip) if remote_ip else True,
        })

    order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'BLOCKED': 3, 'LOW': 4, 'NONE': 5}
    conns.sort(key=lambda x: order.get(x['threat'], 9))
    return conns

def update_active_sites(conns: list):
    """Track external web connections with resolved hostnames."""
    now = time.time()
    seen_keys = set()
    for c in conns:
        ip   = c.get('remote_ip', '')
        port = c.get('remote_port', 0)
        # Include all external ESTABLISHED connections (IPv4 and IPv6)
        if not ip or c.get('private') or c.get('status') not in ('ESTABLISHED',):
            continue
        # Track all external ESTABLISHED connections, highlight web ports
        key = ip
        seen_keys.add(key)
        hostname = c.get('hostname', ip)
        if key in active_sites:
            active_sites[key]['last_seen']  = now
            active_sites[key]['count']     += 1
            active_sites[key]['hostname']   = hostname
            active_sites[key]['process']    = c.get('process', '-')
            active_sites[key]['port']       = port
            active_sites[key]['threat']     = c.get('threat', 'NONE')
        else:
            active_sites[key] = {
                'ip':         ip,
                'hostname':   hostname,
                'port':       port,
                'process':    c.get('process', '-'),
                'first_seen': now,
                'last_seen':  now,
                'count':      1,
                'threat':     c.get('threat', 'NONE'),
                'web':        port in WEB_PORTS,
            }
    # Expire sites not seen for 120 seconds
    expired = [k for k, v in active_sites.items() if now - v['last_seen'] > 120]
    for k in expired:
        del active_sites[k]

def get_active_sites_payload() -> list:
    now = time.time()
    rows = []
    for v in sorted(active_sites.values(), key=lambda x: x['last_seen'], reverse=True):
        rows.append({
            **v,
            'age_s':      int(now - v['first_seen']),
            'idle_s':     int(now - v['last_seen']),
        })
    return rows

def get_listening_ports() -> list:
    seen   = set()
    result = []
    for row in _get_lsof_connections():
        if row['status'] == 'LISTEN' and row['local_port']:
            k = row['local_port']
            if k in seen:
                continue
            seen.add(k)
            result.append({
                'address': f"{row['local_ip']}:{row['local_port']}",
                'port':    row['local_port'],
                'process': row['process'],
                'pid':     row['pid'],
                'flagged': row['local_port'] in SUSPICIOUS_PORTS,
            })
    return sorted(result, key=lambda x: x['port'])

def get_network_routes() -> list:
    routes = []
    try:
        out = subprocess.run(
            ['netstat', '-rn'], capture_output=True, text=True, timeout=5
        ).stdout
        for line in out.splitlines()[4:]:
            parts = line.split()
            if len(parts) >= 4:
                routes.append({
                    'dest':      parts[0],
                    'gateway':   parts[1],
                    'flags':     parts[2],
                    'interface': parts[3],
                })
    except Exception:
        pass
    return routes[:25]

# ─── Camera & Microphone Privacy Monitor ─────────────────────────────────────

# Apps known to legitimately use the microphone
_MIC_APPS = {
    'zoom', 'facetime', 'discord', 'teams', 'webex', 'skype',
    'telegram', 'whatsapp', 'obs', 'audacity', 'quicktime',
    'google chrome', 'chrome', 'firefox', 'safari', 'opera',
    'siri', 'corespeech', 'speechrecognitiond', 'callservicesd',
    'meet', 'slack', 'signal', 'loom', 'screenflow',
}

_privacy_state = {'camera': False, 'mic': False, 'cam_app': '', 'mic_apps': []}
_privacy_last_check = 0.0

def _camera_status():
    """Returns (active: bool, app: str). Uses Apple Silicon ioreg keys."""
    # ── Apple Silicon (M1/M2/M3/M4): FrontCameraStreaming / FrontCameraActive ──
    try:
        r = subprocess.run(
            ['ioreg', '-l', '-d', '5'],
            capture_output=True, text=True, timeout=5
        )
        out = r.stdout
        streaming = re.search(r'"FrontCameraStreaming"\s*=\s*(Yes|No)', out)
        active    = re.search(r'"FrontCameraActive"\s*=\s*(Yes|No)', out)
        back      = re.search(r'"BackCameraActive"\s*=\s*(Yes|No)', out)
        is_on = any([
            streaming and streaming.group(1) == 'Yes',
            active    and active.group(1)    == 'Yes',
            back      and back.group(1)      == 'Yes',
        ])
        if is_on:
            return True, _find_camera_app()
    except Exception:
        pass
    # ── Intel Mac fallback: VDCAssistant process ──
    try:
        for daemon in ('VDCAssistant', 'CMIOExtensionCameraAssistant'):
            r = subprocess.run(['pgrep', '-x', daemon],
                               capture_output=True, text=True, timeout=2)
            if r.returncode == 0:
                return True, _find_camera_app()
    except Exception:
        pass
    return False, ''

def _find_camera_app() -> str:
    """Best-effort: find which app opened the camera via lsof."""
    try:
        r = subprocess.run(
            ['lsof', '-n', '-c', 'VDCAssistant'],
            capture_output=True, text=True, timeout=3
        )
        names = {ln.split()[0] for ln in r.stdout.splitlines()[1:] if ln}
        names.discard('VDCAssistant')
        if names:
            return ', '.join(sorted(names)[:3])
    except Exception:
        pass
    # Also check which foreground video apps are running
    try:
        r = subprocess.run(['ps', '-axo', 'comm='],
                           capture_output=True, text=True, timeout=3)
        video_apps = []
        for line in r.stdout.splitlines():
            app = line.strip().split('/')[-1].lower()
            if any(k in app for k in ('facetime', 'zoom', 'chrome', 'safari',
                                       'teams', 'discord', 'webex', 'meet')):
                video_apps.append(app)
        if video_apps:
            return ', '.join(sorted(set(video_apps))[:3])
    except Exception:
        pass
    return 'Unknown'

def _mic_status():
    """Returns (active: bool, apps: list[str]).
    Uses lsof coreaudio connections + known mic-app heuristic."""
    try:
        r = subprocess.run(['lsof', '-n'], capture_output=True, text=True, timeout=5)
        connected = set()
        for line in r.stdout.splitlines():
            if 'coreaudio' in line.lower():
                connected.add(line.split()[0].lower())
        mic_apps = sorted({a for a in connected
                           if any(m in a for m in _MIC_APPS)})
        # Also check for speechrecognitiond / callservicesd as strong mic indicators
        strong = any(a in connected for a in
                     ('speechrecognitiond', 'callservicesd', 'corespeechd',
                      'avconferenced', 'audiocapturerd'))
        return (bool(mic_apps) or strong), mic_apps
    except Exception:
        return False, []

def check_privacy():
    """Poll camera + mic state; fire events on state changes. Runs every 2 s."""
    global _privacy_last_check
    now = time.time()
    if now - _privacy_last_check < 2:
        return _privacy_state.copy()
    _privacy_last_check = now

    cam_on,  cam_app  = _camera_status()
    mic_on,  mic_apps = _mic_status()

    # ── Camera state change ──
    if cam_on != _privacy_state['camera']:
        _privacy_state['camera']  = cam_on
        _privacy_state['cam_app'] = cam_app
        if cam_on:
            add_event('HIGH', 'CAMERA_ON', 'localhost',
                      f'Camera activated — app: {cam_app or "Unknown"}',
                      'Verify this is authorized')
        else:
            add_event('INFO', 'CAMERA_OFF', 'localhost', 'Camera deactivated')

    # ── Mic state change ──
    if mic_on != _privacy_state['mic']:
        _privacy_state['mic']      = mic_on
        _privacy_state['mic_apps'] = mic_apps
        if mic_on:
            add_event('MEDIUM', 'MIC_ON', 'localhost',
                      f'Microphone activated — apps: {", ".join(mic_apps) or "Unknown"}',
                      'Verify this is authorized')
        else:
            add_event('INFO', 'MIC_OFF', 'localhost', 'Microphone deactivated')

    return _privacy_state.copy()

# ─── macOS Log Parsing (SSH / Auth brute-force detection) ────────────────────

_last_log_check = 0.0
_seen_log_ips: dict = defaultdict(int)  # ip -> failure_count this cycle

# The address is matched at the end of the message, because the username before
# it is chosen by whoever is trying to log in.
_AUTH_PATTERNS = [
    re.compile(r'Failed password for .* from (\S+) port \d+'),
    re.compile(r'Invalid user .* from (\S+) port \d+'),
    re.compile(r'authentication error for .* from (\S+)'),
]

def _count_auth_failures(text: str) -> dict:
    """Return {ip: failures}. One attempt can log several kinds of line, so use
    the most frequent kind for each IP instead of adding them up."""
    totals: dict = defaultdict(int)
    for pattern in _AUTH_PATTERNS:
        counts: dict = defaultdict(int)
        for line in text.splitlines():
            m  = pattern.search(line)
            ip = _clean_ip(m.group(1)) if m else ''
            if ip:
                counts[ip] += 1
        for ip, n in counts.items():
            totals[ip] = max(totals[ip], n)
    return dict(totals)

def check_auth_logs():
    global _last_log_check
    now = time.time()
    if now - _last_log_check < 30:
        return
    _last_log_check = now

    try:
        result = subprocess.run(
            ['log', 'show', '--last', '2m',
             '--predicate',
             'process BEGINSWITH "sshd" OR process == "sudo" OR '
             'eventMessage CONTAINS "authentication failure" OR '
             'eventMessage CONTAINS "Invalid user"',
             '--style', 'compact'],
            capture_output=True, text=True, timeout=10
        )
        ip_failures = _count_auth_failures(result.stdout)
        for ip in [ip for ip in _seen_log_ips if ip not in ip_failures]:
            del _seen_log_ips[ip]   # that burst is over; alert again next time
        for ip, count in ip_failures.items():
            if count >= 3 and _seen_log_ips.get(ip, 0) < count:
                _seen_log_ips[ip] = count
                add_event(
                    'HIGH', 'BRUTE_FORCE', ip,
                    f"Brute-force attempt: {count} auth failures from {ip}",
                    'Recommend: block IP'
                )
    except Exception:
        pass

# ─── Background Monitor Loop ─────────────────────────────────────────────────

def _monitor_loop():
    # Reset threat trackers so stale data from a previous run doesn't fire alerts
    global _known_conns
    _known_conns = set()
    _new_conns.clear()
    _last_alert.clear()

    # Seed baseline
    c = psutil.net_io_counters()
    _net_baseline['bytes_sent'] = c.bytes_sent
    _net_baseline['bytes_recv'] = c.bytes_recv
    _net_baseline['ts']         = time.time()
    # Warm up cpu_percent (first call returns 0)
    psutil.cpu_percent(interval=None)
    time.sleep(0.5)

    while True:
        try:
            cpu    = get_cpu_metrics()
            memory = get_memory_metrics()
            disk   = get_disk_metrics()
            net_io = get_network_io()
            conns  = get_connections()
            if not conns:
                print(f'[DEBUG] get_connections() returned 0 — lsof test:', flush=True)
                test = subprocess.run(['lsof','-i','TCP','-n','-P'], capture_output=True, text=True, timeout=5)
                print(f'[DEBUG] lsof returncode={test.returncode} lines={len(test.stdout.splitlines())}', flush=True)

            # Fire events for new high-threat connections
            for conn in conns:
                if conn['threat'] in ('HIGH', 'CRITICAL') and conn['remote_ip']:
                    key = (conn['remote_ip'], conn['threat'])
                    if time.time() - _last_alert.get(key, 0) > ALERT_COOLDOWN:
                        _last_alert[key] = time.time()
                        add_event(
                            conn['threat'], 'THREAT_CONNECTION', conn['remote_ip'],
                            f"Suspicious connection {conn['remote_ip']}→{conn['local']} "
                            f"[{conn['process']}] status={conn['status']}",
                            'Investigate / Block'
                        )

            update_active_sites(conns)
            privacy = check_privacy()
            check_auth_logs()

            # Compute overall threat level
            tmap = {c['threat'] for c in conns}
            if 'CRITICAL' in tmap:
                tlevel, tlevel_color = 'CRITICAL', '#ff0000'
            elif 'HIGH' in tmap:
                tlevel, tlevel_color = 'HIGH', '#ff6600'
            elif 'MEDIUM' in tmap:
                tlevel, tlevel_color = 'MEDIUM', '#ffaa00'
            else:
                tlevel, tlevel_color = 'LOW', '#00ff88'

            payload = {
                'ts':             datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'cpu':            cpu,
                'memory':         memory,
                'disk':           disk,
                'network':        net_io,
                'connections':    conns,
                'conn_count':     len(conns),
                'external_conns': sum(1 for c in conns if not c['private'] and c['remote_ip']),
                'threat_level':   tlevel,
                'threat_color':   tlevel_color,
                'high_count':     sum(1 for c in conns if c['threat'] in ('HIGH', 'CRITICAL')),
                'medium_count':   sum(1 for c in conns if c['threat'] == 'MEDIUM'),
                'blocked_count':  len(blocked_ips),
                'event_count':    len(threat_events),
                'active_sites':   get_active_sites_payload(),
                'privacy':        privacy,
            }
            socketio.emit('metrics', payload, namespace='/')

        except Exception as e:
            print(f'[MONITOR ERROR] {type(e).__name__}: {e}', flush=True)

        time.sleep(1)

# ─── Flask Routes ─────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return send_file(os.path.join(_HERE, 'dashboard.html'))

@app.route('/api/status')
def api_status():
    return jsonify({
        'blocked_ips': list(blocked_ips),
        'events':      list(threat_events)[:100],
        'routes':      get_network_routes(),
        'listening':   get_listening_ports(),
        'gpu':         get_gpu_metrics(),
    })

@app.route('/api/disk/add', methods=['POST'])
def api_disk_add():
    data = request.get_json() or {}
    path  = data.get('path', '').strip()
    label = data.get('label', '').strip() or path
    if not path:
        return jsonify({'ok': False, 'error': 'path required'}), 400
    # Avoid duplicates
    if any(e['path'] == path for e in _custom_disk_paths):
        return jsonify({'ok': False, 'error': 'already added'}), 409
    _custom_disk_paths.append({'label': label, 'path': path})
    return jsonify({'ok': True})

@app.route('/api/disk/remove', methods=['POST'])
def api_disk_remove():
    path = (request.get_json() or {}).get('path', '').strip()
    before = len(_custom_disk_paths)
    _custom_disk_paths[:] = [e for e in _custom_disk_paths if e['path'] != path]
    return jsonify({'ok': len(_custom_disk_paths) < before})

@app.route('/api/disk/system-remove', methods=['POST'])
def api_disk_system_remove():
    device = (request.get_json() or {}).get('device', '').strip()
    if not device:
        return jsonify({'ok': False, 'error': 'device required'}), 400
    _removed_system_disks.add(device)
    return jsonify({'ok': True})

@app.route('/api/disk/system-restore', methods=['POST'])
def api_disk_system_restore():
    device = (request.get_json() or {}).get('device', '').strip()
    _removed_system_disks.discard(device)
    return jsonify({'ok': True, 'removed': list(_removed_system_disks)})

@app.route('/api/disk/removed', methods=['GET'])
def api_disk_removed():
    return jsonify({'removed': list(_removed_system_disks)})

# ─── Firewall (pf) ────────────────────────────────────────────────────────────

# The stock macOS /etc/pf.conf evaluates every anchor under com.apple/, so rules
# placed here take effect without editing any system file.
_PF_ANCHOR    = 'com.apple/localsiem'
_BLOCK_FILE   = os.path.join(_HERE, 'blocked_ips.json')
_firewall_lock = threading.Lock()

def _pf_command(ips, kill_ip: str = '') -> str:
    """Shell command that makes pf block exactly these IPs. ips must be clean."""
    rules = []
    if ips:
        rules = [
            f"table <siem_blocked> persist {{ {', '.join(sorted(ips))} }}",
            'block drop quick from <siem_blocked> to any',
            'block drop quick from any to <siem_blocked>',
        ]
    quoted = ' '.join(f"'{r}'" for r in rules) or "''"
    pf  = '/sbin/pfctl'
    cmd = f"printf '%s\\n' {quoted} | {pf} -a {_PF_ANCHOR} -f - || exit 1"
    if ips:
        cmd += (f"; {pf} -s info | grep -q 'Status: Enabled' || {pf} -E || exit 1"
                f"; {pf} -sr | grep -q 'anchor \"com.apple/\\*\"' || exit 1")
    if kill_ip:   # drop connections that are already open
        anywhere = '::/0' if ':' in kill_ip else '0.0.0.0/0'
        cmd += f"; {pf} -k {kill_ip}; {pf} -k {anywhere} -k {kill_ip}; true"
    return cmd

def _apply_firewall(ips, kill_ip: str = '') -> bool:
    """Apply the block list. macOS shows its own administrator password prompt."""
    try:
        r = subprocess.run(
            ['osascript',
             '-e', 'on run argv',
             '-e', 'do shell script (item 1 of argv) with administrator privileges',
             '-e', 'end run',
             _pf_command(ips, kill_ip)],
            capture_output=True, timeout=120
        )
        return r.returncode == 0
    except Exception:
        return False

def _save_blocked():
    try:
        with open(_BLOCK_FILE, 'w') as f:
            json.dump({'boot': psutil.boot_time(), 'ips': sorted(blocked_ips)}, f)
    except OSError as e:
        print(f'[WARN] could not save block list: {e}', flush=True)

def _load_blocked():
    """pf rules outlive this server but not a reboot, so only reload the list if
    the Mac has not restarted since it was saved."""
    try:
        with open(_BLOCK_FILE) as f:
            data = json.load(f)
        if abs(data['boot'] - psutil.boot_time()) < 60:
            blocked_ips.update(ip for ip in map(_clean_ip, data['ips']) if ip)
    except (OSError, ValueError, KeyError, TypeError):
        pass

@app.route('/api/block', methods=['POST'])
def api_block():
    ip = _clean_ip((request.get_json() or {}).get('ip', ''))
    if not ip:
        return jsonify({'error': 'Invalid IP'}), 400
    addr = ipaddress.ip_address(ip)
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
        return jsonify({'error': 'This address cannot be blocked'}), 400

    with _firewall_lock:
        if ip in blocked_ips:
            return jsonify({'status': 'already_blocked', 'ip': ip})
        if not _apply_firewall(blocked_ips | {ip}, kill_ip=ip):
            add_event('MEDIUM', 'BLOCK_FAILED', ip, f"IP {ip} was NOT blocked",
                      'Firewall change was cancelled or failed')
            return jsonify({'error': f'{ip} was NOT blocked. The firewall change was cancelled or failed.'}), 500
        blocked_ips.add(ip)
        _save_blocked()

    add_event('INFO', 'IP_BLOCKED', ip, f"IP {ip} blocked in the macOS firewall")
    socketio.emit('blocked_update', list(blocked_ips), namespace='/')
    return jsonify({'status': 'blocked', 'ip': ip, 'method': 'pf_firewall'})

@app.route('/api/unblock', methods=['POST'])
def api_unblock():
    ip = _clean_ip((request.get_json() or {}).get('ip', ''))
    with _firewall_lock:
        if ip not in blocked_ips:
            return jsonify({'error': 'That IP is not blocked'}), 404
        if not _apply_firewall(blocked_ips - {ip}):
            return jsonify({'error': f'{ip} is still blocked. The firewall change was cancelled or failed.'}), 500
        blocked_ips.discard(ip)
        _save_blocked()
    add_event('INFO', 'IP_UNBLOCKED', ip, f"IP {ip} unblocked")
    socketio.emit('blocked_update', list(blocked_ips), namespace='/')
    return jsonify({'status': 'unblocked', 'ip': ip})

@app.route('/api/events')
def api_events():
    return jsonify(list(threat_events))

# ─── Country flag emoji helper ────────────────────────────────────────────────

def _country_flag(code: str) -> str:
    if not code or len(code) != 2:
        return '🌐'
    return chr(0x1F1E6 + ord(code[0].upper()) - ord('A')) + \
           chr(0x1F1E6 + ord(code[1].upper()) - ord('A'))

# ─── IP Investigation ─────────────────────────────────────────────────────────

@app.route('/api/investigate/<path:ip>')
def api_investigate(ip):
    import urllib.request, urllib.error

    ip = _clean_ip(ip)
    if not ip:
        return jsonify({'error': 'Invalid IP'}), 400

    result = {
        'ip':        ip,
        'geo':       {},
        'rdns':      '',
        'traceroute': [],
        'connections': [],
        'whois_summary': '',
    }

    # 1. Geolocation via ip-api.com
    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,regionName,city,zip,isp,org,as,query,threat"
        with urllib.request.urlopen(url, timeout=5) as r:
            geo = json.loads(r.read().decode())
            if geo.get('status') == 'success':
                geo['flag'] = _country_flag(geo.get('countryCode', ''))
                result['geo'] = geo
    except Exception:
        pass

    # 2. Reverse DNS
    try:
        result['rdns'] = socket.gethostbyaddr(ip)[0]
    except Exception:
        result['rdns'] = ip

    # 3. Traceroute (max 15 hops, 1 probe, 2s timeout per hop)
    try:
        tr = subprocess.run(
            ['traceroute6' if ':' in ip else 'traceroute', '-m', '15', '-q', '1', '-w', '2', ip],
            capture_output=True, text=True, timeout=35
        )
        hops = []
        for line in tr.stdout.splitlines()[1:]:
            m = re.match(r'\s*(\d+)\s+(.+)', line)
            if not m:
                continue
            hop_num = int(m.group(1))
            rest = m.group(2).strip()
            if rest.startswith('*'):
                hops.append({'hop': hop_num, 'host': '*', 'ip': '', 'ms': ''})
                continue
            # Parse "hostname (ip)  x.xxx ms" or "ip  x.xxx ms"
            host_m = re.match(r'([^\s(]+)(?:\s+\(([^)]+)\))?\s+([\d.]+)\s+ms', rest)
            if host_m:
                h = host_m.group(1)
                raw_ip = host_m.group(2) or h
                ms = host_m.group(3)
                # Try geo for each hop
                hop_geo = {}
                try:
                    if not ipaddress.ip_address(raw_ip).is_private:
                        with urllib.request.urlopen(
                            f"http://ip-api.com/json/{raw_ip}?fields=country,countryCode,city,isp",
                            timeout=3
                        ) as r2:
                            hop_geo = json.loads(r2.read().decode())
                            hop_geo['flag'] = _country_flag(hop_geo.get('countryCode', ''))
                except Exception:
                    pass
                hops.append({'hop': hop_num, 'host': h, 'ip': raw_ip, 'ms': ms, 'geo': hop_geo})
            else:
                hops.append({'hop': hop_num, 'host': rest, 'ip': '', 'ms': ''})
        result['traceroute'] = hops
    except Exception as e:
        print(f'[WARN] traceroute failed: {e}', flush=True)
        result['traceroute'] = [{'hop': 1, 'host': 'Traceroute failed or timed out', 'ip': '', 'ms': ''}]

    # 4. Active connections from this IP right now
    try:
        active = [c for c in get_connections() if c.get('remote_ip') == ip]
        result['connections'] = active[:20]
    except Exception:
        pass

    # 5. Quick whois summary (first 15 lines)
    try:
        w = subprocess.run(['whois', ip], capture_output=True, text=True, timeout=8)
        lines = [l for l in w.stdout.splitlines()
                 if l.strip() and not l.startswith('%') and not l.startswith('#')][:15]
        result['whois_summary'] = '\n'.join(lines)
    except Exception:
        pass

    return jsonify(result)

# ─── Socket.IO Events ─────────────────────────────────────────────────────────

@socketio.on('connect')
def on_connect():
    emit('init', {
        'blocked_ips': list(blocked_ips),
        'events':      list(threat_events)[:100],
        'gpu':         get_gpu_metrics(),
        'routes':      get_network_routes(),
        'listening':   get_listening_ports(),
    })

@socketio.on('request_routes')
def on_routes():
    emit('routes_update', get_network_routes())

@socketio.on('request_listening')
def on_listening():
    emit('listening_update', get_listening_ports())

# ─── Entry Point ──────────────────────────────────────────────────────────────

if __name__ == '__main__':
    print()
    print('  ╔══════════════════════════════════════════╗')
    print('  ║   LOCAL SIEM  —  Blue Team Monitor       ║')
    print('  ║   Dashboard → http://localhost:5555      ║')
    print('  ╚══════════════════════════════════════════╝')
    print()

    _load_blocked()
    add_event('INFO', 'SYSTEM_START', 'localhost',
              f'SIEM monitor started on {psutil.cpu_count()} CPU cores')

    t = threading.Thread(target=_monitor_loop, daemon=True)
    t.start()

    socketio.run(app, host='127.0.0.1', port=PORT, debug=False, use_reloader=False, allow_unsafe_werkzeug=True)
