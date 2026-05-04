"""
core/network_monitor.py — Katman 1: Gerçek Zamanlı Ağ İzleyici
═══════════════════════════════════════════════════════════════
Gereksinim: pip install psutil  (başka kurulum yok)

Ne izler:
  - Bilgisayardaki tüm aktif dış bağlantılar (kim nereye bağlanıyor)
  - Dinleyen (LISTEN) portlar
  - Şüpheli process isimleri (nmap, nikto, metasploit...)
  - Tek bir process'ten bağlantı patlaması (port taraması belirtisi)
  - NetworkAnomalyDetector (ML) ile anormal trafik örüntüleri
"""

import time
import socket
import logging
import threading
import platform
from datetime import datetime, timezone
from dataclasses import dataclass
from typing import Callable

import psutil
import pandas as pd

logger = logging.getLogger(__name__)


class _ConnWithPid:
    """
    macOS'ta proc.connections() döndürdüğü pconn nesnelerinde pid alanı yoktur.
    Bu wrapper pid'i dışarıdan ekler — conn.pid her OS'ta tutarlı çalışır.
    """
    __slots__ = ("fd","family","type","laddr","raddr","status","pid")
    def __init__(self, conn, pid: int):
        self.fd = conn.fd; self.family = conn.family; self.type = conn.type
        self.laddr = conn.laddr; self.raddr = conn.raddr
        self.status = conn.status; self.pid = pid


def _safe_net_connections() -> list:
    """
    macOS'ta psutil.net_connections() tüm process'leri okumaya çalışır
    ve AccessDenied verir. Bu fonksiyon her process'i ayrı ayrı sorgular,
    izin hatası verenleri atlar. macOS'ta pid manuel eklenir (_ConnWithPid).
    """
    try:
        return psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        conns = []
        for proc in psutil.process_iter(["pid"]):
            try:
                for c in proc.connections(kind="inet"):
                    conns.append(_ConnWithPid(c, proc.pid))
            except (psutil.AccessDenied, psutil.NoSuchProcess, PermissionError):
                pass
        return conns

# ─────────────────────────────────────────────────────────────
# Sabitler
# ─────────────────────────────────────────────────────────────

SUSPICIOUS_PORTS = {
    22:    ("SSH",           "medium"),
    23:    ("Telnet",        "high"),
    25:    ("SMTP",          "medium"),
    445:   ("SMB",           "high"),
    1433:  ("MSSQL",         "high"),
    3306:  ("MySQL",         "high"),
    3389:  ("RDP",           "critical"),
    4444:  ("Metasploit",    "critical"),
    5900:  ("VNC",           "high"),
    6666:  ("IRC/Botnet",    "critical"),
    6667:  ("IRC/Botnet",    "critical"),
    9200:  ("Elasticsearch", "high"),
    27017: ("MongoDB",       "high"),
}

SUSPICIOUS_PROCESSES = {
    "nmap", "nikto", "sqlmap", "metasploit", "msfconsole",
    "hydra", "hashcat", "john", "aircrack", "tcpdump",
    "netcat", "ncat", "socat", "masscan", "gobuster",
}

# Tarayıcı ve sistem process'leri false-positive üretmesin
SAFE_PROCESSES = {
    "chrome", "firefox", "safari", "code", "node", "electron",
    "steam", "spotify", "slack", "zoom", "teams", "dropbox",
    "icloud", "onedrive", "updater", "installer", "systemd",
    "launchd", "svchost", "kernel_task",
}

# Bu portlara gelen yeni bağlantılar rapor edilmez (gürültü)
IGNORE_NEW_CONN_PORTS = {80, 443, 53, 123, 8080, 8443, 8501, 5000}

# Burst eşiği: bir process aynı anda kaç farklı dış IP'ye bağlanabilir?
BURST_IP_THRESHOLD = 15


# ─────────────────────────────────────────────────────────────
# Veri Yapısı
# ─────────────────────────────────────────────────────────────

@dataclass
class NetworkEvent:
    timestamp:   datetime
    event_type:  str
    severity:    str
    source:      str
    description: str
    evidence:    str
    rule_id:     str

    def to_dict(self) -> dict:
        return {
            "timestamp":   pd.Timestamp(self.timestamp),
            "source_ip":   self.source,
            "attack_type": self.event_type,
            "severity":    self.severity,
            "description": self.description,
            "evidence":    self.evidence,
            "rule_id":     self.rule_id,
            "ai_summary":  "",
        }


# ─────────────────────────────────────────────────────────────
# Ana Sınıf
# ─────────────────────────────────────────────────────────────

class NetworkMonitor:

    def __init__(
        self,
        callback: Callable[[list[NetworkEvent]], None],
        poll_interval: float = 5.0,
    ):
        self.callback      = callback
        self.poll_interval = poll_interval

        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        self._prev_connections: set = set()
        self._ml_detector = None

        try:
            from core.network_ml import NetworkAnomalyDetector
            self._ml_detector = NetworkAnomalyDetector()
            logger.info("NetworkML modülü yüklendi.")
        except Exception as e:
            logger.warning(f"NetworkML yüklenemedi: {e}")

        try:
            self._my_ip = socket.gethostbyname(socket.gethostname())
        except Exception:
            self._my_ip = "127.0.0.1"

    # ── Public API ────────────────────────────────────────────

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._loop, name="NetworkMonitor", daemon=True
        )
        self._thread.start()
        logger.info(f"NetworkMonitor başlatıldı — {self.poll_interval}s aralık")

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=5)
        logger.info("NetworkMonitor durduruldu.")

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def _build_snapshot_from_data(self, conns, pmap, stats, now) -> dict:
        """
        Zaten alınmış conns/pmap/stats verilerinden snapshot dict oluşturur.
        Ek psutil OS çağrısı yapmaz — _analyze() içinden çağrılır.
        """
        open_ports = []
        seen_ports: set = set()
        for c in conns:
            if c.status == "LISTEN" and c.laddr and c.laddr.port not in seen_ports:
                seen_ports.add(c.laddr.port)
                svc, sev = SUSPICIOUS_PORTS.get(c.laddr.port, ("", "low"))
                open_ports.append({
                    "port":     c.laddr.port,
                    "service":  svc or "—",
                    "severity": sev,
                    "process":  pmap.get(c.pid, {}).get("name", "?"),
                })
        ext_conns = [
            {
                "process":     pmap.get(c.pid, {}).get("name", "?"),
                "pid":         c.pid,
                "remote_ip":   c.raddr.ip,
                "remote_port": c.raddr.port,
                "status":      c.status,
            }
            for c in conns
            if c.raddr and not _is_local(c.raddr.ip)
        ]
        sent_mb = round(stats.bytes_sent / 1_048_576, 2) if stats else 0.0
        recv_mb = round(stats.bytes_recv / 1_048_576, 2) if stats else 0.0
        return {
            "timestamp":          now,
            "open_ports":         sorted(open_ports, key=lambda x: x["port"]),
            "active_connections": ext_conns,
            "total_connections":  len(conns),
            "bytes_sent_mb":      sent_mb,
            "bytes_recv_mb":      recv_mb,
        }

    def get_snapshot(self) -> dict:
        """
        Anlık ağ durumu.
        Dashboard 'Canlı Ağ Durumu' paneli için kullanılır.
        """
        try:
            conns    = _safe_net_connections()
            pmap     = self._process_map()
            stats    = psutil.net_io_counters()

            open_ports = []
            seen_ports = set()
            for c in conns:
                if c.status == "LISTEN" and c.laddr and c.laddr.port not in seen_ports:
                    seen_ports.add(c.laddr.port)
                    svc, sev = SUSPICIOUS_PORTS.get(c.laddr.port, ("", "low"))
                    open_ports.append({
                        "port": c.laddr.port,
                        "service": svc or "—",
                        "severity": sev,
                        "process": pmap.get(c.pid, {}).get("name", "?"),
                    })

            ext_conns = [
                {
                    "process":     pmap.get(c.pid, {}).get("name", "?"),
                    "pid":         c.pid,
                    "remote_ip":   c.raddr.ip,
                    "remote_port": c.raddr.port,
                    "status":      c.status,
                }
                for c in conns
                if c.raddr and not _is_local(c.raddr.ip)
            ]

            return {
                "timestamp":          datetime.now(timezone.utc),
                "open_ports":         sorted(open_ports, key=lambda x: x["port"]),
                "active_connections": ext_conns,
                "total_connections":  len(conns),
                "bytes_sent_mb":      round(stats.bytes_sent / 1_048_576, 2),
                "bytes_recv_mb":      round(stats.bytes_recv / 1_048_576, 2),
            }
        except (psutil.AccessDenied, PermissionError):
            return {"error": "Erişim reddedildi — sudo ile çalıştırmayı dene"}
        except Exception as e:
            return {"error": str(e)}

    # ── İzleme Döngüsü ────────────────────────────────────────

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                events = self._analyze()
                if events:
                    self.callback(events)
            except Exception as e:
                logger.error(f"NetworkMonitor hata: {e}", exc_info=True)
            self._stop_event.wait(timeout=self.poll_interval)

    def _analyze(self) -> list[NetworkEvent]:
        events = []
        now    = datetime.now(timezone.utc)

        try:
            conns = _safe_net_connections()
        except (psutil.AccessDenied, PermissionError):
            return events

        pmap = self._process_map()

        events.extend(self._detect_suspicious_ports(conns, pmap, now))
        events.extend(self._detect_suspicious_processes(pmap, now))
        events.extend(self._detect_burst(conns, pmap, now))
        events.extend(self._detect_new_connections(conns, pmap, now))

        # ML anomali tespiti
        # DÜZELTME (BUG #6): Önceki versiyon get_snapshot() çağırıyordu;
        # bu psutil.net_connections() ve process_iter()'ı TEKRAR çalıştırıyordu.
        # Her detection döngüsünde 2× pahalı OS çağrısı yapılıyordu.
        # Artık zaten alınmış conns/pmap/stats üzerinden snapshot oluşturuluyor.
        if self._ml_detector:
            try:
                stats = psutil.net_io_counters()
            except Exception:
                stats = None
            snap     = self._build_snapshot_from_data(conns, pmap, stats, now)
            ml_event = self._ml_detector.add_snapshot(snap)
            if ml_event:
                events.append(NetworkEvent(
                    timestamp   = ml_event["timestamp"].to_pydatetime(),
                    event_type  = ml_event["attack_type"],
                    severity    = ml_event["severity"],
                    source      = ml_event["source_ip"],
                    description = ml_event["description"],
                    evidence    = ml_event["evidence"],
                    rule_id     = ml_event["rule_id"],
                ))

        # Snapshot güncelle
        self._prev_connections = {
            (c.laddr, c.raddr, c.pid) for c in conns if c.raddr
        }

        return events

    # ── Tespit Metodları ──────────────────────────────────────

    def _detect_suspicious_ports(self, conns, pmap, now) -> list[NetworkEvent]:
        events, seen = [], set()
        for c in conns:
            if not c.raddr:
                continue
            port = c.raddr.port
            if port not in SUSPICIOUS_PORTS or (c.pid, port) in seen:
                continue
            seen.add((c.pid, port))
            svc, sev   = SUSPICIOUS_PORTS[port]
            proc_name  = pmap.get(c.pid, {}).get("name", "?")
            events.append(NetworkEvent(
                timestamp   = now,
                event_type  = f"Şüpheli Port Bağlantısı ({svc})",
                severity    = sev,
                source      = c.raddr.ip,
                description = (
                    f"'{proc_name}' şüpheli servise bağlandı: "
                    f"{c.raddr.ip}:{port} ({svc})"
                ),
                evidence    = (
                    f"PID:{c.pid} | {proc_name} | "
                    f"{c.laddr.ip}:{c.laddr.port} → {c.raddr.ip}:{port}"
                ),
                rule_id     = f"NET_PORT_{port}",
            ))
        return events

    def _detect_suspicious_processes(self, pmap, now) -> list[NetworkEvent]:
        events = []
        for pid, info in pmap.items():
            name = (info.get("name") or "").lower()
            if any(s in name for s in SUSPICIOUS_PROCESSES):
                events.append(NetworkEvent(
                    timestamp   = now,
                    event_type  = "Şüpheli Process Tespiti",
                    severity    = "critical",
                    source      = info.get("username", "sistem"),
                    description = f"Saldırı aracı process'i çalışıyor: '{info['name']}'",
                    evidence    = (
                        f"PID:{pid} | {info['name']} | "
                        f"Kullanıcı:{info.get('username','?')} | "
                        f"Yol:{info.get('exe','?')}"
                    ),
                    rule_id     = "NET_PROC_001",
                ))
        return events

    def _detect_burst(self, conns, pmap, now) -> list[NetworkEvent]:
        events  = []
        pid_ips: dict[int, set] = {}
        for c in conns:
            if c.raddr and not _is_local(c.raddr.ip):
                pid_ips.setdefault(c.pid, set()).add(c.raddr.ip)

        for pid, ips in pid_ips.items():
            if len(ips) < BURST_IP_THRESHOLD:
                continue
            proc = pmap.get(pid, {}).get("name", "?").lower()
            if any(s in proc for s in SAFE_PROCESSES):
                continue
            events.append(NetworkEvent(
                timestamp   = now,
                event_type  = "Bağlantı Patlaması",
                severity    = "high",
                source      = proc,
                description = (
                    f"'{proc}' aynı anda {len(ips)} farklı dış IP'ye bağlı. "
                    f"Port taraması veya veri sızdırma olabilir."
                ),
                evidence    = (
                    f"PID:{pid} | Unique IP: {len(ips)} | "
                    f"Örnek: {', '.join(list(ips)[:5])}"
                ),
                rule_id     = "NET_BURST_001",
            ))
        return events

    def _detect_new_connections(self, conns, pmap, now) -> list[NetworkEvent]:
        events  = []
        current = {(c.laddr, c.raddr, c.pid) for c in conns if c.raddr}
        new     = current - self._prev_connections

        for laddr, raddr, pid in new:
            if not raddr:
                continue
            if _is_local(raddr.ip):
                continue
            if raddr.port in IGNORE_NEW_CONN_PORTS:
                continue
            proc = pmap.get(pid, {}).get("name", "?")
            events.append(NetworkEvent(
                timestamp   = now,
                event_type  = "Yeni Dış Bağlantı",
                severity    = "low",
                source      = raddr.ip,
                description = f"'{proc}' yeni dış bağlantı kurdu: {raddr.ip}:{raddr.port}",
                evidence    = (
                    f"PID:{pid} | {proc} | "
                    f"{laddr.ip}:{laddr.port} → {raddr.ip}:{raddr.port}"
                ),
                rule_id     = "NET_NEW_001",
            ))
        return events

    # ── Yardımcı ─────────────────────────────────────────────

    def _process_map(self) -> dict[int, dict]:
        pmap = {}
        for p in psutil.process_iter(["pid", "name", "exe", "username"]):
            try:
                pmap[p.pid] = p.info
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        return pmap


def _is_local(ip: str) -> bool:
    if (
        ip.startswith("127.")    or
        ip.startswith("192.168.") or
        ip.startswith("10.")     or
        ip in ("::1", "0.0.0.0")
    ):
        return True
    # RFC 1918: 172.16.0.0/12 → 172.16.x.x – 172.31.x.x
    if ip.startswith("172."):
        try:
            second_octet = int(ip.split(".")[1])
            return 16 <= second_octet <= 31
        except (IndexError, ValueError):
            pass
    return False