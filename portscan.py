# -*- coding: utf-8 -*-
"""포트 스캐너 v3 (nmap 스타일 + 위험도 해설)
- 일반 스캔: TCP connect / 스텔스 스캔: SYN 반개방 (scapy + Npcap)
- 대상: IP 한 개, 쉼표로 여러 개, 대역(192.168.0.0/24, 최대 /22)
- 결과 표 + 행을 누르면 상세(배너·판단 근거·조치), 이전 스캔과 비교, HTML·CSV 보고서
- 한국 환경 점검 프리셋(공유기·CCTV·NAS), 배너 버전 기반 CVE 참고 후보
※ 반드시 본인 소유이거나 스캔을 허락받은 장비에만 사용하세요.
"""
import sys, os, socket, ctypes, threading, queue, time, argparse, html, datetime, webbrowser, ipaddress, json, errno, csv, re
from urllib.parse import quote
from concurrent.futures import ThreadPoolExecutor
import tkinter as tk
from tkinter import ttk, messagebox

HERE = os.path.dirname(os.path.abspath(__file__))
HIST = os.path.join(HERE, "기록", "history.json")

# ───────── 포트 지식표: 포트 -> (서비스, 주의도, 설명, 조치) ─────────
H, M, L, Q = "높음", "중간", "낮음", "확인 필요"
PORT_INFO = {
    21: ("FTP", H, "파일 전송인데 아이디·비밀번호가 암호화되지 않고 전달됩니다.", "SFTP/FTPS 로 바꾸고, 쓰지 않으면 차단하세요."),
    22: ("SSH", M, "원격 접속 서비스입니다. 무차별 대입 공격의 단골 대상입니다.", "비밀번호 대신 키 인증, 접속 IP 제한, 루트 로그인 차단."),
    23: ("Telnet", H, "암호화 없는 원격 접속입니다. 입력한 내용이 그대로 노출됩니다.", "즉시 차단하고 SSH 를 쓰세요."),
    25: ("SMTP", M, "메일 전송 서버입니다. 열린 릴레이면 스팸 발송에 악용됩니다.", "인증 필수 설정, 외부 릴레이 차단."),
    53: ("DNS", M, "이름 풀이 서버입니다. 증폭 공격과 영역 전송 정보 유출 위험이 있습니다.", "재귀 질의 제한, 영역 전송 차단."),
    80: ("HTTP", L, "암호화 없는 웹 서비스입니다.", "HTTPS 로 자동 이동시키고 관리자 페이지는 외부에 열지 마세요."),
    110: ("POP3", M, "암호화 없는 메일 수신입니다.", "POP3S(995) 로 교체."),
    111: ("rpcbind", H, "RPC 서비스 목록을 알려 줘서 공격 정찰에 쓰입니다.", "외부 차단, 필요 없으면 중지."),
    135: ("MS-RPC", H, "Windows 원격 호출 서비스입니다. 외부에 노출되면 침투 경로가 됩니다.", "방화벽에서 외부 접근 차단."),
    139: ("NetBIOS", H, "Windows 파일·프린터 공유(구형)입니다. 정보 노출과 공유 폴더 접근에 쓰입니다.", "외부 차단, 불필요하면 NetBIOS 비활성화."),
    143: ("IMAP", M, "암호화 없는 메일 수신입니다.", "IMAPS(993) 로 교체."),
    443: ("HTTPS", L, "암호화된 웹 서비스입니다. 인증서·TLS 버전만 점검하면 됩니다.", "TLS 1.2 이상, 인증서 만료 확인."),
    445: ("SMB", H, "Windows 파일 공유입니다. 랜섬웨어·EternalBlue 같은 대형 공격이 이 포트를 노렸습니다.", "외부 차단, SMBv1 비활성화, 최신 패치."),
    902: ("VMware 인증", M, "VMware 가상머신 관리 서비스입니다. VMware 를 쓰지 않으면 필요 없습니다.", "VMware 를 안 쓰면 서비스 중지, 쓰더라도 외부 차단."),
    912: ("VMware 인증", M, "VMware 가상머신 관리 서비스입니다. VMware 를 쓰지 않으면 필요 없습니다.", "VMware 를 안 쓰면 서비스 중지, 쓰더라도 외부 차단."),
    993: ("IMAPS", L, "암호화된 메일 수신입니다.", "별도 조치 없음. 인증서 점검."),
    995: ("POP3S", L, "암호화된 메일 수신입니다.", "별도 조치 없음. 인증서 점검."),
    1433: ("MS SQL", H, "데이터베이스입니다. 외부에 열면 계정 대입·데이터 탈취 대상이 됩니다.", "외부 차단, 필요한 IP 만 허용."),
    1521: ("Oracle DB", H, "데이터베이스입니다. 외부 노출 시 데이터 탈취 위험이 큽니다.", "외부 차단, 필요한 IP 만 허용."),
    3306: ("MySQL", H, "데이터베이스입니다. 외부 노출 시 계정 대입·데이터 탈취 위험이 큽니다.", "외부 차단, 필요한 IP 만 허용."),
    3389: ("RDP", H, "Windows 원격 데스크톱입니다. 랜섬웨어 침투의 대표 경로입니다.", "외부 차단, VPN 경유, 네트워크 수준 인증(NLA) 사용."),
    5040: ("Windows 서비스", L, "Windows 내부 장치 서비스로 보입니다.", "외부에 열려 있지 않다면 조치 불필요."),
    5357: ("WSD", M, "Windows 장치 검색 서비스입니다.", "공용 네트워크에서는 차단."),
    5432: ("PostgreSQL", H, "데이터베이스입니다. 외부 노출 시 데이터 탈취 위험이 있습니다.", "외부 차단, pg_hba.conf 로 접속 IP 제한."),
    5900: ("VNC", H, "원격 화면 제어입니다. 약한 인증이 많아 침투 경로가 됩니다.", "외부 차단, VPN 경유, 강한 비밀번호."),
    5985: ("WinRM", M, "Windows 원격 관리입니다. 계정이 탈취되면 원격 명령 실행이 가능합니다.", "필요한 IP 만 허용."),
    6379: ("Redis", H, "인증 없이 열려 있는 경우가 많아 데이터 유출·서버 장악에 악용됩니다.", "외부 차단, 비밀번호와 bind 설정."),
    8080: ("HTTP 대체", M, "개발·관리용 웹 서비스가 자주 쓰는 포트입니다.", "관리 화면이면 외부 차단, 인증 확인."),
    8443: ("HTTPS 대체", L, "관리 콘솔이 자주 쓰는 포트입니다.", "관리 화면이면 접속 IP 제한."),
    27017: ("MongoDB", H, "인증 없이 열려 있다가 대량 유출된 사례가 많습니다.", "외부 차단, 인증 활성화."),
    # 한국 환경(공유기·CCTV·NAS)에서 자주 보이는 포트. 서비스 이름은 '후보'이며 장비 종류를 확정하지 않습니다.
    389: ("LDAP", H, "디렉터리 서비스입니다. 암호화 없이 열려 있으면 계정 정보가 노출될 수 있습니다.", "외부 차단, LDAPS(636) 사용, 접근 대역 제한."),
    465: ("SMTPS", L, "암호화된 메일 전송입니다.", "인증서 점검, 릴레이 제한 확인."),
    554: ("RTSP (CCTV 후보)", M, "영상 스트리밍 포트입니다. CCTV·NVR 이 인증 없이 영상을 내보내는 경우가 있습니다.", "인증 설정, 기본 암호 변경, 외부 노출 차단."),
    587: ("SMTP 제출", L, "메일 제출 서비스입니다.", "인증 필수·TLS 설정 확인."),
    636: ("LDAPS", L, "암호화된 디렉터리 서비스입니다.", "인증서 점검, 접근 대역 제한."),
    873: ("rsync", H, "파일 동기화 서비스입니다. 인증 없이 열려 있으면 파일이 그대로 받아집니다.", "외부 차단, 인증 설정."),
    2049: ("NFS", H, "네트워크 파일 공유입니다. 설정이 느슨하면 외부에서 마운트됩니다.", "외부 차단, 허용 IP 제한."),
    2323: ("Telnet 대체", H, "Telnet 을 다른 포트로 연 것으로 보입니다. IoT 악성코드가 자주 노리는 포트입니다.", "Telnet 비활성화, 기본 계정 제거, 외부 차단."),
    5000: ("NAS/웹 관리 (후보)", M, "NAS 나 장비 관리 웹이 자주 쓰는 포트입니다.", "외부 노출 차단, 관리자 MFA, 최신 업데이트."),
    5001: ("NAS HTTPS (후보)", M, "NAS 관리 웹(HTTPS)이 자주 쓰는 포트입니다.", "외부 노출 차단, 관리자 MFA, 최신 업데이트."),
    6690: ("Synology Drive (후보)", M, "NAS 동기화 서비스가 자주 쓰는 포트입니다.", "필요한 대역만 허용, 업데이트."),
    7547: ("CWMP/TR-069 (공유기 후보)", M, "통신사 원격 관리 포트입니다. 노출되면 공유기 공격에 악용된 사례가 있습니다.", "통신사 허용 대역·펌웨어 확인 (변경 전 통신사 안내 확인)."),
    8000: ("웹/CCTV (후보)", M, "웹 관리나 CCTV 서비스가 자주 쓰는 포트입니다.", "인증 확인, 외부 노출 차단."),
    8081: ("웹/장비 관리 (후보)", M, "장비 관리 웹이 자주 쓰는 포트입니다.", "관리 화면이면 외부 차단, 인증 확인."),
    8554: ("RTSP 대체 (CCTV 후보)", M, "영상 스트리밍 대체 포트입니다.", "인증 설정, 기본 암호 변경, 외부 노출 차단."),
    9000: ("장비/웹 (후보)", M, "관리 콘솔이나 CCTV 가 자주 쓰는 포트입니다.", "인증 확인, 외부 노출 차단."),
    9200: ("Elasticsearch", H, "인증 없이 열려 있으면 저장된 데이터가 그대로 조회됩니다.", "외부 차단, 인증 활성화."),
    11211: ("Memcached", H, "인증 없이 열려 있으면 정보 유출과 증폭 공격에 쓰입니다.", "외부 차단, bind 설정."),
    37777: ("CCTV 전용 (후보)", M, "일부 CCTV·NVR 이 쓰는 전용 서비스 포트입니다.", "기본 암호 변경, 외부 노출 차단, 펌웨어 확인."),
}

# 한국 환경 점검 항목: 포트 -> 점검 문구 목록 (참고용이며 장비 종류를 확정하지 않음)
KR_CHECKS = {}
for _ports, _label in (
    ((80, 443, 8080, 8081, 8443), "공유기/장비 웹 관리: 원격 관리·포트포워딩·UPnP 설정 검토, 관리자 암호 변경 및 펌웨어 업데이트"),
    ((23, 2323), "공유기/IoT: Telnet 비활성화, 기본 계정 제거 및 관리망 분리"),
    ((554, 8554, 8000, 9000, 37777), "CCTV/NVR: 영상·관리 서비스 인증, 기본 암호 변경, 외부 노출 차단 및 펌웨어 확인"),
    ((21, 22, 139, 445, 873, 2049, 5000, 5001, 6690), "NAS: 공유 권한·게스트 계정·관리자 MFA·업데이트·오프라인 백업 점검"),
    ((7547,), "공유기 통신사 원격 관리: 통신사 허용 대역·펌웨어 확인, 변경 전 통신사 안내 확인"),
):
    for _port in _ports:
        KR_CHECKS.setdefault(_port, []).append(_label)
_KR = {
    "공유기": [23, 53, 80, 443, 2323, 7547, 8080, 8081, 8443],
    "CCTV": [80, 443, 554, 8000, 8080, 8443, 8554, 9000, 37777],
    "NAS": [21, 22, 80, 139, 443, 445, 873, 2049, 5000, 5001, 6690, 8080, 8081],
}
UNKNOWN = ("알 수 없음", Q, "알려진 서비스 목록에 없습니다. 어떤 프로그램이 쓰는지 확인이 필요합니다.",
           "`netstat -ano` 로 해당 포트를 쓰는 프로그램을 찾고, 필요 없으면 종료하세요.")
RANK = {H: 0, M: 1, Q: 2, L: 3}
COMMON_PORTS = sorted(set(PORT_INFO) | {20, 67, 69, 88, 119, 123, 137, 138, 161, 389, 465, 500, 514, 515, 587, 631, 636, 873,
                                        1080, 1723, 2049, 2375, 3000, 5000, 5060, 5601, 5986, 7001, 8000, 8008, 8081, 8888,
                                        9000, 9090, 9200, 9300, 11211})
SPEEDS = {"느리게": (50, 2.0), "보통": (200, 1.0), "빠르게": (500, 0.5)}
KOREA_PORTS = sorted({p for v in _KR.values() for p in v})
PRESETS = ["주요 포트", "한국 환경 (공유기·CCTV·NAS)", "전체 포트 (1-65535)", "직접 입력"]
P_COMMON, P_KOREA, P_ALL, P_CUSTOM = PRESETS

# ───────── 색 (무광 다크 + 민트) ─────────
BG, CARD, MINT, TEXT, MUTED, FIELD = "#171821", "#21222D", "#A9DFD8", "#E6E6EA", "#8A8B98", "#2B2C3A"
LEVEL_COLOR = {H: "#FF7B7B", M: "#F2B25C", Q: "#8FB1FF", L: "#7BD6A0"}


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def info_for(port):
    if port in PORT_INFO:
        return PORT_INFO[port]
    try:
        name = socket.getservbyport(port, "tcp")
    except OSError:
        return UNKNOWN
    return (name, Q, f"서비스 이름은 {name} 로 추정되지만 위험도 정보가 없습니다.", UNKNOWN[3])


def parse_ports(text):
    ports = set()
    for part in text.replace(" ", "").split(","):
        if not part:
            continue
        if "-" in part:
            a, b = (int(x) for x in part.split("-", 1))
            if not (1 <= a <= b <= 65535):
                raise ValueError("포트 범위는 1~65535 입니다")
            ports.update(range(a, b + 1))
        else:
            p = int(part)
            if not 1 <= p <= 65535:
                raise ValueError("포트 범위는 1~65535 입니다")
            ports.add(p)
    if not ports:
        raise ValueError("포트를 입력하세요")
    return sorted(ports)


def ports_to_str(ports):
    out, i = [], 0
    while i < len(ports):
        j = i
        while j + 1 < len(ports) and ports[j + 1] == ports[j] + 1:
            j += 1
        out.append(str(ports[i]) if i == j else f"{ports[i]}-{ports[j]}")
        i = j + 1
    return ",".join(out)


def parse_targets(text):
    ips = []
    for part in text.replace(",", " ").split():
        if "/" in part:
            net = ipaddress.ip_network(part, strict=False)
            if net.version != 4 or net.prefixlen < 22:
                raise ValueError("대역은 IPv4 /22(1024개) 이하만 지원합니다")
            ips.extend(str(h) for h in (net.hosts() if net.prefixlen < 32 else [net.network_address]))
        else:
            ips.append(socket.gethostbyname(part))
    ips = list(dict.fromkeys(ips))
    if not ips:
        raise ValueError("대상 IP 를 입력하세요")
    if len(ips) > 1024:
        raise ValueError("대상은 최대 1024개입니다")
    return ips


# ───────── 서비스 배너 ─────────
def grab_banner(ip, port, timeout=1.5):
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        s.settimeout(timeout)
        try:
            if port in (80, 8080, 8000, 8008, 8888):
                s.sendall(b"HEAD / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n")
            data = s.recv(256)
        except OSError:
            data = b""
        finally:
            s.close()
        text = data.decode("utf-8", "replace").replace("\r", "").strip()
        lines = [x.strip() for x in text.split("\n") if x.strip()]
        keep = [x for x in lines if x.lower().startswith(("server:", "http/"))] or lines[:1]
        return " | ".join(keep)[:160]
    except OSError:
        return ""


def detect_service(banner):
    b = banner.lower()
    if b.startswith("ssh-"):
        return "SSH"
    if b.startswith("http/"):
        return "HTTP"
    if "ftp" in b[:40]:
        return "FTP"
    if "smtp" in b[:60] or b.startswith("220 ") and "mail" in b[:60]:
        return "SMTP"
    if b.startswith("+ok") and "pop" in b:
        return "POP3"
    if "imap" in b[:40]:
        return "IMAP"
    return None


def vulnerability_info(banner):
    """배너 버전으로 보는 CVE '참고 후보'. 배포판 백포트·설정은 반영하지 못하므로 확정이 아니다."""
    product, version, cves = "", "", []
    m = re.search(r"Apache/(\d+\.\d+\.\d+)(?![\d.])", banner, re.I)
    if m:
        product, version = "Apache HTTP Server", m.group(1)
        if version == "2.4.49":
            cves.append("CVE-2021-41773")
        if version in ("2.4.49", "2.4.50"):
            cves.append("CVE-2021-42013")
    else:
        m = re.search(r"OpenSSH_(\d+)\.(\d+)(p\d+)?(?![\w.])", banner)
        if m:
            product, version = "OpenSSH", m.group(0)[8:]
            if (8, 5) <= (int(m[1]), int(m[2])) < (9, 8) and m[3] == "p1":
                cves.append("CVE-2024-6387")
    refs = [("https://httpd.apache.org/security/vulnerabilities_24.html#" + c) if product == "Apache HTTP Server"
            else "https://www.openssh.com/security.html" for c in cves]
    if product:
        refs.append("https://nvd.nist.gov/vuln/search/results?query=" + quote(product + " " + version))
    note = ("참고 후보입니다. OS·설정·배포판 보안 패치를 확인하세요. 후보가 없다고 안전하다는 뜻은 아닙니다."
            if product else "버전을 확인하지 못했습니다.")
    return dict(product=product, version=version, cve_candidates=cves, references=refs, vulnerability_note=note)


# ───────── 스캔 엔진 ─────────
class Stats:
    def __init__(self):
        self.hosts_total = self.hosts_done = self.done = self.total = 0
        self.current = ""
        self.state = "대기"
        self.t0 = time.time()
        self.lock = threading.Lock()

    def add(self, n=1):
        with self.lock:
            self.done += n


def discover(ips, stats, stop, workers):
    """여러 대상일 때 살아있는 장비만 추린다. 연결 성공이나 거부(RST)면 살아있다고 본다."""
    probe_ports = (445, 135, 80, 443, 22, 3389, 139, 8080)
    alive = []
    lock = threading.Lock()

    def check(ip):
        if stop.is_set():
            return
        for p in probe_ports:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.5)
            try:
                r = s.connect_ex((ip, p))
            except OSError:
                r = -1
            finally:
                s.close()
            if r == 0 or r in (errno.ECONNREFUSED, 10061):
                with lock:
                    alive.append(ip)
                return

    stats.state = "장비 찾는 중"
    with ThreadPoolExecutor(max_workers=min(workers, 256)) as ex:
        list(ex.map(check, ips))
    return sorted(alive, key=lambda x: ipaddress.ip_address(x))


def scan_connect(ip, ports, stats, stop, workers, timeout):
    opened, lock = [], threading.Lock()

    def probe(p):
        if stop.is_set():
            return
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            if s.connect_ex((ip, p)) == 0:
                with lock:
                    opened.append(p)
        except OSError:
            pass
        finally:
            s.close()
            stats.add()

    with ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(probe, ports))
    return opened


def scan_syn(ip, ports, stats, stop, workers, timeout):
    from scapy.all import IP, TCP, sr, send, conf
    conf.verb = 0
    opened, BATCH = [], 256
    for i in range(0, len(ports), BATCH):
        if stop.is_set():
            break
        chunk = ports[i:i + BATCH]
        pkts = [IP(dst=ip) / TCP(sport=40000 + (j % 2000), dport=p, flags="S", seq=1000 + j) for j, p in enumerate(chunk)]
        ans, _ = sr(pkts, timeout=max(timeout * 2, 1.5), retry=1, verbose=0)
        for snd, rcv in ans:
            if rcv.haslayer(TCP) and int(rcv[TCP].flags) & 0x12 == 0x12:
                opened.append(snd[TCP].dport)
                send(IP(dst=ip) / TCP(sport=snd[TCP].sport, dport=snd[TCP].dport, flags="R", seq=snd[TCP].seq + 1))
        stats.add(len(chunk))
    return opened


def build_row(ip, port, banner):
    name, level, desc, fix = info_for(port)
    svc, source, note = name, "포트 번호로 추정", ""
    if banner:
        det = detect_service(banner)
        source = "배너로 확인"
        if det:
            if det.lower() not in name.lower() and name != UNKNOWN[0]:
                note = f"포트 번호가 보통 쓰이는 서비스({name})와 배너가 알려 주는 서비스({det})가 다릅니다."
            svc = det
        else:
            source = "배너 수신(서비스 판별 불가)"
    return dict(ip=ip, port=port, service=svc, level=level, desc=desc, fix=fix, banner=banner,
                source=source, note=note, change="", korea_checks=KR_CHECKS.get(port, []), **vulnerability_info(banner))


def run_scan(ips, ports, mode, speed, want_banner, stats, stop, emit):
    workers, timeout = SPEEDS[speed]
    stats.t0 = time.time()
    stats.state = "검사 중"
    alive = discover(ips, stats, stop, workers) if len(ips) > 1 else ips
    emit("log", f"대상 {len(ips)}개 중 응답 장비 {len(alive)}개 / 포트 {len(ports)}개 / "
                f"{'스텔스(SYN)' if mode == 'stealth' else '일반(connect)'} / 속도 {speed}")
    stats.hosts_total, stats.total, stats.done, stats.hosts_done = len(alive), len(alive) * len(ports), 0, 0
    stats.state = "검사 중"
    rows = []
    for ip in alive:
        if stop.is_set():
            break
        stats.current = ip
        try:
            opened = (scan_syn if mode == "stealth" else scan_connect)(ip, ports, stats, stop, workers, timeout)
        except Exception as e:
            emit("log", f"[{ip}] 오류: {e}")
            stats.hosts_done += 1
            continue
        banners = {}
        if want_banner and opened and not stop.is_set():
            stats.state = "서비스 정보 수집 중"
            with ThreadPoolExecutor(max_workers=16) as ex:
                for p, b in zip(opened, ex.map(lambda p: grab_banner(ip, p, min(timeout + 0.5, 2.0)), opened)):
                    banners[p] = b
            stats.state = "검사 중"
        for p in sorted(opened):
            r = build_row(ip, p, banners.get(p, ""))
            rows.append(r)
            emit("row", r)
        emit("log", f"[{ip}] 열린 포트 {len(opened)}개")
        stats.hosts_done += 1
    stats.state = "중단됨" if stop.is_set() else "완료"
    return rows, alive


# ───────── 이전 스캔과 비교 ─────────
def load_hist():
    try:
        with open(HIST, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_hist(h):
    os.makedirs(os.path.dirname(HIST), exist_ok=True)
    with open(HIST, "w", encoding="utf-8") as f:
        json.dump(h, f, ensure_ascii=False, indent=1)


def diff_and_update(rows, alive, ports, completed, want_banner=True):
    """이전 기록과 비교한 변경 목록을 돌려주고, 완료된 스캔이면 이번 결과를 새 기준으로 저장한다.
    배너 수집을 껐을 때는 배너 비교를 하지 않고 이전 배너를 그대로 보존한다."""
    hist, changes, pset = load_hist(), [], set(ports)
    now = {}
    for r in rows:
        prev_b = (hist.get(r["ip"]) or {}).get("ports", {}).get(str(r["port"]), "")
        now.setdefault(r["ip"], {})[str(r["port"])] = r["banner"] if want_banner else prev_b   # 끄면 이전 값 유지
    for ip in alive:
        cur, prev = now.get(ip, {}), hist.get(ip)
        if not prev:
            continue
        pports = prev["ports"]
        for p, b in cur.items():
            if p not in pports:
                changes.append((ip, int(p), "새로 열림", ""))
            elif b != pports[p]:
                changes.append((ip, int(p), "배너 변경", f"{pports[p] or '(없음)'}  →  {b or '(없음)'}"))
        for p, b in pports.items():
            if int(p) in pset and p not in cur:
                changes.append((ip, int(p), "닫힘", ""))
    had_prev = {ip: bool(hist.get(ip)) for ip in alive}
    for r in rows:
        for c in changes:
            if c[0] == r["ip"] and c[1] == r["port"] and c[2] in ("새로 열림", "배너 변경"):
                r["change"] = c[2]
    if completed:
        for ip in alive:
            hist[ip] = {"time": f"{datetime.datetime.now():%Y-%m-%d %H:%M}", "ports": now.get(ip, {})}
        save_hist(hist)
    return changes, had_prev


# ───────── 요약·보고서 ─────────
def explain(r, private):
    lines = [f"{r['ip']}:{r['port']}  {r['service']}  ·  위험도(포트 기준) {r['level']}", "",
             "[판단 근거]",
             f"- 포트 기준: {r['port']}번은 보통 '{info_for(r['port'])[0]}' 에 쓰입니다. {r['desc']}"]
    if r["banner"]:
        lines.append(f"- 실제 확인: 서비스가 보낸 배너 → {r['banner']}   ({r['source']})")
    else:
        lines.append("- 실제 확인: 배너를 받지 못했습니다. 서비스 이름은 포트 번호로 추정한 것입니다.")
    if r["note"]:
        lines.append(f"- 주의: {r['note']}")
    lines.append("- 노출 범위: " + ("사설 IP 입니다. 같은 내부망에서만 열려 있다면 실제 위험은 낮아집니다." if private
                                  else "공인 IP 입니다. 인터넷에서 실제로 접근되는지 확인이 필요합니다."))
    if r.get("product"):
        cve = ", ".join(r["cve_candidates"]) or "등록된 후보 없음"
        lines.append(f"- 버전 참고: {r['product']} {r['version']} → CVE 후보: {cve}  ({r['vulnerability_note']})")
    lines += ["- 이 등급은 '열려 있다는 사실 + 그 포트의 일반적 성격'에 근거한 주의도이며, 취약점이 있다는 뜻은 아닙니다.", "",
              "[조치]", r["fix"]]
    if r.get("korea_checks"):
        lines += ["", "[한국 환경 점검]"] + [f"- {c}" for c in r["korea_checks"]]
    if r.get("references"):
        lines += ["", "[참고 링크]"] + [f"- {u}" for u in r["references"]]
    return "\n".join(lines)


def summarize(rows, alive, secs):
    cnt = {k: sum(1 for r in rows if r["level"] == k) for k in (H, M, Q, L)}
    lines = [f"응답 장비 {len(alive)}개 · 열린 포트 {len(rows)}개 · {secs:.1f}초",
             f"위험도(포트 기준): 높음 {cnt[H]} / 중간 {cnt[M]} / 확인 필요 {cnt[Q]} / 낮음 {cnt[L]}"]
    todo = sorted([r for r in rows if r["level"] in (H, M)], key=lambda r: (RANK[r["level"]], r["ip"], r["port"]))
    for r in todo[:6]:
        lines.append(f"  - {r['ip']} {r['port']}/{r['service']} ({r['level']}): {r['fix']}")
    return "\n".join(lines)


def csv_cell(v):
    """엑셀에서 수식으로 실행되지 않도록 = + - @ 로 시작하는 값 앞에 '를 붙인다."""
    if isinstance(v, list):
        v = " | ".join(v)
    if isinstance(v, str) and v.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + v
    return v


CSV_COLS = ("ip", "port", "service", "level", "source", "change", "desc", "fix", "banner", "korea_checks",
            "product", "version", "cve_candidates", "references", "vulnerability_note")


def save_csv(rows, path):
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(CSV_COLS)
        for r in sorted(rows, key=lambda r: (RANK[r["level"]], ipaddress.ip_address(r["ip"]), r["port"])):
            w.writerow([csv_cell(r.get(c, "")) for c in CSV_COLS])


def make_html(rows, alive, secs, mode, changes, state):
    color = {H: "#d64545", M: "#d99a2b", Q: "#5b7fd6", L: "#3aa876"}
    body = ""
    for r in sorted(rows, key=lambda r: (RANK[r["level"]], r["ip"], r["port"])):
        body += (f"<tr><td>{r['ip']}</td><td>{r['port']}</td><td>{html.escape(r['service'])}<br><small>{r['source']}</small></td>"
                 f"<td style='color:{color[r['level']]};font-weight:700'>{r['level']}</td>"
                 f"<td>{html.escape(r['desc'])}</td><td>{html.escape(r['fix'])}</td><td>{html.escape(r['banner'])}{html.escape(' · CVE 후보: ' + ', '.join(r['cve_candidates'])) if r.get('cve_candidates') else ''}</td></tr>")
    ch = "".join(f"<li>{ip}:{p} {k} {html.escape(d)}</li>" for ip, p, k, d in changes) or "<li>변경 없음 또는 이전 기록 없음</li>"
    summ = html.escape(summarize(rows, alive, secs)).replace("\n", "<br>")
    return f"""<!doctype html><html lang="ko"><meta charset="utf-8"><title>포트 스캔 보고서</title>
<style>body{{font-family:'Malgun Gothic',sans-serif;margin:32px;color:#222}}table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #ccc;padding:8px;vertical-align:top;font-size:14px}}th{{background:#f1f1f1}}</style>
<h1>포트 스캔 보고서</h1><p>{datetime.datetime.now():%Y-%m-%d %H:%M} · {'스텔스(SYN)' if mode == 'stealth' else '일반(connect)'} · 상태: {state}</p>
<p style="background:#f7f7f7;padding:12px;line-height:1.7">{summ}</p>
<h3>이전 스캔 대비 변경</h3><ul>{ch}</ul>
<table><tr><th>IP</th><th>포트</th><th>서비스(출처)</th><th>위험도(포트 기준)</th><th>설명</th><th>조치</th><th>배너</th></tr>{body}</table>
<p style="color:#888;margin-top:24px">포트 스캔은 열려 있는지만 확인하며 취약점 존재를 확정하지 않습니다. 본인 소유이거나 허락받은 장비에만 사용하세요.</p></html>"""


# ───────── 화면 ─────────
class App(tk.Tk):
    def __init__(self, target="", mode="normal", ports="", speed="보통", auto=False):
        super().__init__()
        self.title("포트 스캐너")
        self.geometry("1040x900")
        self.minsize(900, 720)
        self.configure(bg=BG)
        self.q = queue.Queue()
        self.stop = threading.Event()
        self.stats = Stats()
        self.worker = None
        self.try_elevate = False
        self.rows, self.row_by_iid, self.changes = [], {}, []
        self.last = None   # dict(rows, alive, secs, mode, changes, state)
        self._style()
        self._build(target, mode, ports, speed)
        self.bind("<Return>", lambda _e: self.start())
        self.after(100, self.pump)
        self.after(200, self.tick)
        if auto:
            self.after(300, self.start)

    # --- 스타일 ---
    def _style(self):
        s = ttk.Style(self)
        s.theme_use("clam")
        s.configure(".", background=BG, foreground=TEXT, fieldbackground=FIELD, font=("Malgun Gothic", 10))
        s.configure("TFrame", background=BG)
        s.configure("Card.TFrame", background=CARD)
        s.configure("TLabel", background=BG, foreground=TEXT)
        s.configure("Muted.TLabel", foreground=MUTED)
        s.configure("Card.TLabel", background=CARD)
        s.configure("CardMuted.TLabel", background=CARD, foreground=MUTED, font=("Malgun Gothic", 9))
        s.configure("Big.TLabel", background=CARD, foreground=MINT, font=("Malgun Gothic", 22, "bold"))
        s.configure("TEntry", fieldbackground=FIELD, foreground=TEXT, bordercolor=FIELD, insertcolor=TEXT, padding=5)
        s.configure("TCombobox", fieldbackground=FIELD, background=FIELD, foreground=TEXT, arrowcolor=MINT, bordercolor=FIELD, padding=4)
        s.map("TCombobox", fieldbackground=[("readonly", FIELD)], foreground=[("readonly", TEXT)])
        s.configure("TButton", background=CARD, foreground=TEXT, bordercolor=CARD, padding=(12, 6))
        s.map("TButton", background=[("active", "#2D2E3D"), ("disabled", "#1D1E28")], foreground=[("disabled", "#5A5B68")])
        s.configure("Accent.TButton", background=MINT, foreground="#10231F", bordercolor=MINT, padding=(16, 6), font=("Malgun Gothic", 10, "bold"))
        s.map("Accent.TButton", background=[("active", "#C2EBE5"), ("disabled", "#3A4A47")], foreground=[("disabled", "#7A8A87")])
        s.configure("TRadiobutton", background=BG, foreground=TEXT)
        s.configure("TCheckbutton", background=BG, foreground=TEXT)
        s.map("TRadiobutton", background=[("active", BG)])
        s.map("TCheckbutton", background=[("active", BG)])
        s.configure("Treeview", background=CARD, fieldbackground=CARD, foreground=TEXT, rowheight=28, borderwidth=0)
        s.configure("Treeview.Heading", background="#2A2B38", foreground=MUTED, borderwidth=0, padding=6)
        s.map("Treeview", background=[("selected", "#34454A")], foreground=[("selected", "#FFFFFF")])
        s.configure("TNotebook", background=BG, borderwidth=0)
        s.configure("TNotebook.Tab", background=BG, foreground=MUTED, padding=(14, 6))
        s.map("TNotebook.Tab", background=[("selected", CARD)], foreground=[("selected", MINT)])
        s.configure("Horizontal.TProgressbar", troughcolor=CARD, background=MINT, bordercolor=CARD, lightcolor=MINT, darkcolor=MINT)

    # --- 구성 ---
    def _build(self, target, mode, ports, speed):
        pad = dict(padx=12)
        top = ttk.Frame(self)
        top.pack(fill="x", pady=(12, 6), **pad)
        ttk.Label(top, text="대상").grid(row=0, column=0, sticky="w")
        self.target = tk.StringVar(value=target)
        e = ttk.Entry(top, textvariable=self.target, width=34)
        e.grid(row=0, column=1, padx=6, sticky="w")
        e.focus()
        ttk.Label(top, text="IP 하나 · 쉼표로 여러 개 · 192.168.0.0/24 같은 대역", style="Muted.TLabel").grid(row=0, column=2, columnspan=3, sticky="w", padx=6)

        ttk.Label(top, text="포트").grid(row=1, column=0, sticky="w", pady=6)
        self.preset = tk.StringVar(value=P_COMMON if not ports else P_CUSTOM)
        cb = ttk.Combobox(top, textvariable=self.preset, values=PRESETS, state="readonly", width=26)
        cb.grid(row=1, column=1, padx=6, sticky="w")
        cb.bind("<<ComboboxSelected>>", lambda _e: self._preset_changed())
        self.ports = tk.StringVar(value=ports or "1-1024")
        self.ports_entry = ttk.Entry(top, textvariable=self.ports, width=22)
        self.ports_entry.grid(row=1, column=2, sticky="w", padx=(6, 0))
        ttk.Label(top, text="속도").grid(row=1, column=3, sticky="e", padx=(16, 4))
        self.speed = tk.StringVar(value=speed)
        ttk.Combobox(top, textvariable=self.speed, values=list(SPEEDS), state="readonly", width=8).grid(row=1, column=4, sticky="w")
        self._preset_changed()

        opt = ttk.Frame(top)
        opt.grid(row=2, column=0, columnspan=5, sticky="w", pady=(2, 8))
        self.mode = tk.StringVar(value=mode)
        ttk.Radiobutton(opt, text="일반 스캔", variable=self.mode, value="normal").pack(side="left")
        ttk.Radiobutton(opt, text="스텔스 스캔", variable=self.mode, value="stealth").pack(side="left", padx=14)
        self.banner = tk.BooleanVar(value=True)
        ttk.Checkbutton(opt, text="서비스 정보(배너) 수집", variable=self.banner).pack(side="left", padx=6)

        bt = ttk.Frame(top)
        bt.grid(row=3, column=0, columnspan=5, sticky="w")
        self.btn = ttk.Button(bt, text="스캔 시작", style="Accent.TButton", command=self.start)
        self.btn.pack(side="left")
        self.stopbtn = ttk.Button(bt, text="중단", command=self.do_stop, state="disabled")
        self.stopbtn.pack(side="left", padx=8)
        self.savebtn = ttk.Button(bt, text="보고서 저장 (HTML·CSV)", command=self.save_report, state="disabled")
        self.savebtn.pack(side="left")

        # 요약 카드
        cards = ttk.Frame(self)
        cards.pack(fill="x", pady=8, **pad)
        self.card_vars = {}
        for i, (key, title) in enumerate((("hosts", "발견 장비"), ("ports", "열린 포트"), ("todo", "우선 확인 항목"))):
            f = ttk.Frame(cards, style="Card.TFrame", padding=(16, 10))
            f.grid(row=0, column=i, sticky="ew", padx=(0 if i == 0 else 8, 0))
            cards.columnconfigure(i, weight=1)
            v, sv = tk.StringVar(value="0"), tk.StringVar(value="")
            ttk.Label(f, text=title, style="CardMuted.TLabel").pack(anchor="w")
            ttk.Label(f, textvariable=v, style="Big.TLabel").pack(anchor="w")
            ttk.Label(f, textvariable=sv, style="CardMuted.TLabel").pack(anchor="w")
            self.card_vars[key] = (v, sv)

        # 진행 상황
        pf = ttk.Frame(self)
        pf.pack(fill="x", **pad)
        self.status = tk.StringVar(value="대기 중 — 대상을 입력하고 스캔 시작을 누르세요.")
        ttk.Label(pf, textvariable=self.status, style="Muted.TLabel").pack(anchor="w")
        self.bar = ttk.Progressbar(pf, maximum=100)
        self.bar.pack(fill="x", pady=(4, 0))

        # 결과 탭
        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=12, pady=(8, 0))
        res = ttk.Frame(nb, style="Card.TFrame")
        nb.add(res, text="결과")
        cols = ("ip", "port", "service", "level", "source", "change")
        self.tree = ttk.Treeview(res, columns=cols, show="headings", selectmode="browse", height=6)
        for c, t, w in (("ip", "IP", 130), ("port", "포트", 60), ("service", "서비스", 130),
                        ("level", "위험도 (포트 기준)", 130), ("source", "서비스 확인 방법", 170), ("change", "변화", 90)):
            self.tree.heading(c, text=t)
            self.tree.column(c, width=w, anchor="w")
        for lv, col in LEVEL_COLOR.items():
            self.tree.tag_configure(lv, foreground=col)
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self.show_detail)

        chg = ttk.Frame(nb, style="Card.TFrame")
        nb.add(chg, text="이전 대비 변경")
        self.chg_tree = ttk.Treeview(chg, columns=("ip", "port", "kind", "detail"), show="headings", height=6)
        for c, t, w in (("ip", "IP", 130), ("port", "포트", 60), ("kind", "변화", 100), ("detail", "내용", 500)):
            self.chg_tree.heading(c, text=t)
            self.chg_tree.column(c, width=w, anchor="w")
        self.chg_tree.tag_configure("새로 열림", foreground=LEVEL_COLOR[H])
        self.chg_tree.tag_configure("닫힘", foreground=LEVEL_COLOR[L])
        self.chg_tree.tag_configure("배너 변경", foreground=LEVEL_COLOR[M])
        self.chg_tree.pack(fill="both", expand=True)
        self.chg_note = tk.StringVar(value="")
        ttk.Label(chg, textvariable=self.chg_note, style="CardMuted.TLabel").pack(anchor="w", padx=8, pady=4)

        # 상세 패널
        self.detail = tk.Text(self, height=10, bg=CARD, fg=TEXT, relief="flat", wrap="word", padx=12, pady=8,
                              font=("Malgun Gothic", 10), insertbackground=TEXT, state="disabled")
        self.detail.pack(fill="x", padx=12, pady=(8, 0))
        self._set_text(self.detail, "결과 표에서 행을 누르면 배너·판단 근거·조치 방법이 여기에 나옵니다.")

        # 접이식 로그
        lf = ttk.Frame(self)
        lf.pack(fill="x", padx=12, pady=(6, 8))
        self.log_open = False
        self.logbtn = ttk.Button(lf, text="로그 펼치기 ▾", command=self.toggle_log)
        self.logbtn.pack(anchor="w")
        self.log = tk.Text(lf, height=7, bg=CARD, fg=MUTED, relief="flat", font=("Consolas", 9), state="disabled", padx=8, pady=6)

    # --- 보조 ---
    @staticmethod
    def _set_text(w, text):
        w.config(state="normal")
        w.delete("1.0", "end")
        w.insert("1.0", text)
        w.config(state="disabled")

    def _preset_changed(self):
        self.ports_entry.config(state="normal" if self.preset.get() == P_CUSTOM else "disabled")

    def toggle_log(self):
        self.log_open = not self.log_open
        if self.log_open:
            self.log.pack(fill="x", pady=(4, 0))
            self.logbtn.config(text="로그 접기 ▴")
        else:
            self.log.pack_forget()
            self.logbtn.config(text="로그 펼치기 ▾")

    def emit(self, kind, val):
        self.q.put((kind, val))

    def do_stop(self):
        self.stop.set()
        self.stats.state = "중단 중…"

    def get_ports(self):
        p = self.preset.get()
        if p == P_COMMON:
            return COMMON_PORTS
        if p == P_KOREA:
            return KOREA_PORTS
        if p == P_ALL:
            return list(range(1, 65536))
        return parse_ports(self.ports.get())

    # --- 진행 표시 ---
    def tick(self):
        st = self.stats
        if self.worker and self.worker.is_alive():
            el = int(time.time() - st.t0)
            pct = st.done * 100 / max(st.total, 1)
            self.bar["value"] = pct
            self.status.set(f"{st.state}  ·  현재 {st.current or '-'}  ·  장비 {st.hosts_done}/{st.hosts_total}  ·  "
                            f"포트 {st.done:,}/{st.total:,}  ·  경과 {el // 60:02d}:{el % 60:02d}")
        self.after(200, self.tick)

    def refresh_cards(self):
        rows = self.rows
        hosts = {r["ip"] for r in rows}
        self.card_vars["hosts"][0].set(str(len(hosts)))
        self.card_vars["hosts"][1].set(f"열린 포트가 있는 장비 (응답 {self.stats.hosts_total}개 중)")
        self.card_vars["ports"][0].set(str(len(rows)))
        self.card_vars["ports"][1].set("")
        hi = sum(1 for r in rows if r["level"] == H)
        mid = sum(1 for r in rows if r["level"] == M)
        self.card_vars["todo"][0].set(str(hi + mid))
        self.card_vars["todo"][1].set(f"높음 {hi} · 중간 {mid}")

    def pump(self):
        try:
            while True:
                k, v = self.q.get_nowait()
                if k == "log":
                    self.log.config(state="normal")
                    self.log.insert("end", v + "\n")
                    self.log.see("end")
                    self.log.config(state="disabled")
                elif k == "row":
                    self.rows.append(v)
                    self.refresh_cards()
                elif k == "done":
                    self.finish(v)
        except queue.Empty:
            pass
        self.after(100, self.pump)

    def fill_tree(self):
        self.tree.delete(*self.tree.get_children())
        self.row_by_iid = {}
        for r in sorted(self.rows, key=lambda r: (RANK[r["level"]], ipaddress.ip_address(r["ip"]), r["port"])):
            iid = self.tree.insert("", "end", tags=(r["level"],),
                                   values=(r["ip"], r["port"], r["service"], r["level"], r["source"], r["change"]))
            self.row_by_iid[iid] = r

    def finish(self, res):
        rows, alive, changes, state, secs, mode, had_prev = res
        self.changes = changes
        self.fill_tree()
        self.chg_tree.delete(*self.chg_tree.get_children())
        for ip, p, kind, d in changes:
            self.chg_tree.insert("", "end", values=(ip, p, kind, d), tags=(kind,))
        if not any(had_prev.values()):
            self.chg_note.set("이전 기록이 없어 비교할 수 없습니다. 이번 스캔이 다음 비교의 기준이 됩니다.")
        elif not changes:
            self.chg_note.set("이전 스캔과 달라진 점이 없습니다.")
        else:
            self.chg_note.set(f"이전 스캔 대비 변경 {len(changes)}건")
        self.refresh_cards()
        self.btn.config(state="normal")
        self.stopbtn.config(state="disabled")
        self.last = dict(rows=rows, alive=alive, secs=secs, mode=mode, changes=changes, state=state)
        self.savebtn.config(state="normal" if (rows or alive) else "disabled")
        self.bar["value"] = 100 if state == "완료" else self.bar["value"]
        self.status.set(f"{state}  ·  장비 {self.stats.hosts_done}/{self.stats.hosts_total}  ·  "
                        f"포트 {self.stats.done:,}/{self.stats.total:,}  ·  {secs:.1f}초"
                        + ("  ·  중단 전까지 수집한 결과는 '보고서 저장'으로 남길 수 있습니다." if state == "중단됨" else ""))
        self.emit("log", summarize(rows, alive, secs) + f"\n== 스캔 {state} ==")
        if mode == "stealth" and not is_admin():
            self.try_elevate = True
            self.emit("log", "※ 결과가 이상하면(전부 닫힘 등) 스캔 시작을 한 번 더 누르세요. 관리자 권한으로 다시 열립니다.")

    def show_detail(self, _e=None):
        sel = self.tree.selection()
        if not sel:
            return
        r = self.row_by_iid.get(sel[0])
        if r:
            try:
                private = ipaddress.ip_address(r["ip"]).is_private
            except ValueError:
                private = False
            self._set_text(self.detail, explain(r, private))

    def save_report(self):
        if not self.last:
            return
        d = os.path.join(HERE, "리포트")
        os.makedirs(d, exist_ok=True)
        L_ = self.last
        path = os.path.join(d, f"{datetime.datetime.now():%Y%m%d_%H%M%S}.html")
        save_csv(L_["rows"], path[:-5] + ".csv")
        with open(path, "w", encoding="utf-8") as f:
            f.write(make_html(L_["rows"], L_["alive"], L_["secs"], L_["mode"], L_["changes"], L_["state"]))
        webbrowser.open(path)

    # --- 시작 ---
    def start(self):
        if self.worker and self.worker.is_alive():
            return
        try:
            ips = parse_targets(self.target.get())
            ports = self.get_ports()
        except (ValueError, socket.gaierror) as e:
            messagebox.showerror("입력 오류", f"대상 또는 포트를 확인하세요.\n{e}")
            return
        mode, speed = self.mode.get(), self.speed.get()
        if mode == "stealth":
            if not is_admin() and not self.try_elevate:
                pass
            elif not is_admin():
                args = (f'"{os.path.abspath(sys.argv[0])}" --target "{self.target.get()}" --ports {ports_to_str(ports)} '
                        f'--mode stealth --speed {speed} --auto')
                exe = sys.executable.replace("python.exe", "pythonw.exe")
                r = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, args, None, 1)
                if r > 32:
                    self.destroy()
                else:
                    messagebox.showwarning("권한", "관리자 권한이 허용되지 않아 스텔스 스캔을 할 수 없습니다.")
                return
            try:
                import scapy.all  # noqa
            except Exception:
                messagebox.showerror("준비 필요", "scapy 가 없습니다.  pip install scapy  후 다시 실행하세요.")
                return
        self.stop.clear()
        self.stats = Stats()
        self.rows, self.changes, self.last = [], [], None
        self.tree.delete(*self.tree.get_children())
        self.chg_tree.delete(*self.chg_tree.get_children())
        self.chg_note.set("")
        self._set_text(self.detail, "스캔 중입니다. 결과가 나오면 행을 눌러 상세를 확인하세요.")
        self.log.config(state="normal")
        self.log.delete("1.0", "end")
        self.log.config(state="disabled")
        self.refresh_cards()
        self.bar["value"] = 0
        self.btn.config(state="disabled")
        self.stopbtn.config(state="normal")
        self.savebtn.config(state="disabled")
        banner = self.banner.get()
        stats, stop = self.stats, self.stop

        def job():
            t0 = time.time()
            rows, alive = run_scan(ips, ports, mode, speed, banner, stats, stop, self.emit)
            completed = not stop.is_set()
            changes, had_prev = diff_and_update(rows, alive, ports, completed, banner)
            self.emit("done", (rows, alive, changes, stats.state, time.time() - t0, mode, had_prev))

        self.worker = threading.Thread(target=job, daemon=True)
        self.worker.start()


def main():
    ap = argparse.ArgumentParser(description="포트 스캐너")
    ap.add_argument("--target", "--ip", dest="target", default="")
    ap.add_argument("--ports", default="")
    ap.add_argument("--mode", choices=["normal", "stealth"], default="normal")
    ap.add_argument("--speed", choices=list(SPEEDS), default="보통")
    ap.add_argument("--auto", action="store_true")
    ap.add_argument("--cli", action="store_true", help="창 없이 터미널로 실행")
    ap.add_argument("--no-banner", action="store_true")
    ap.add_argument("--preset", choices=["korea"], help="한국 환경 포트 묶음 (공유기·CCTV·NAS). --ports 가 우선")
    ap.add_argument("--csv", default="", help="결과를 CSV 로 저장 (--cli)")
    ap.add_argument("--shot", default="", help="(개발용) 창 캡처 저장 경로")
    ap.add_argument("--shot-delay", type=int, default=12)
    a = ap.parse_args()
    if a.cli:
        stop, stats = threading.Event(), Stats()
        ports = parse_ports(a.ports) if a.ports else (KOREA_PORTS if a.preset == "korea" else COMMON_PORTS)
        rows, alive = run_scan(parse_targets(a.target), ports, a.mode, a.speed, not a.no_banner, stats, stop, lambda k, v: None)
        changes, _ = diff_and_update(rows, alive, ports, True, not a.no_banner)
        for r in sorted(rows, key=lambda r: (RANK[r["level"]], r["port"])):
            print(f"{r['ip']:>15} {r['port']:>5} {r['service']:<14} {r['level']:<6} {r['source']:<14} {r['banner']}")
        print(summarize(rows, alive, time.time() - stats.t0))
        print("변경:", changes or "없음/이전 기록 없음")
        if a.csv:
            save_csv(rows, a.csv)
            print("CSV 저장:", a.csv)
        return
    app = App(a.target, a.mode, a.ports, a.speed, a.auto)
    if a.shot:   # 개발 확인용: 스캔 후 자기 창만 캡처해 저장하고 종료
        def shoot():
            from PIL import ImageGrab
            kids = app.tree.get_children()
            if kids:
                app.tree.selection_set(kids[0])
            app.attributes("-topmost", True)
            app.update()
            time.sleep(0.5)
            app.update()
            x, y, w, h = app.winfo_rootx(), app.winfo_rooty(), app.winfo_width(), app.winfo_height()
            ImageGrab.grab(bbox=(x, y, x + w, y + h)).save(a.shot)
            app.destroy()
        app.after(a.shot_delay * 1000, shoot)
    app.mainloop()


if __name__ == "__main__":
    main()
