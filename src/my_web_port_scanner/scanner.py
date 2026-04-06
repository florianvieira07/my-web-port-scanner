import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed


COMMON_SERVICES = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    69: "TFTP",
    80: "HTTP",
    110: "POP3",
    111: "RPCbind",
    123: "NTP",
    135: "MS RPC",
    137: "NetBIOS",
    138: "NetBIOS",
    139: "NetBIOS Session",
    143: "IMAP",
    161: "SNMP",
    179: "BGP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    514: "Syslog",
    587: "Submission",
    631: "IPP",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    1723: "PPTP",
    1883: "MQTT",
    2049: "NFS",
    2375: "Docker",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    9200: "Elasticsearch",
    27017: "MongoDB",
}


def resolve_target(target: str) -> str:
    """Résout un nom de domaine en IP."""
    try:
        return socket.gethostbyname(target)
    except socket.gaierror as exc:
        raise ValueError("Nom de domaine ou adresse IP invalide.") from exc


def get_service_name(port: int) -> str:
    """Détermine le nom de service le plus probable pour un port."""
    if port in COMMON_SERVICES:
        return COMMON_SERVICES[port]

    try:
        return socket.getservbyport(port)
    except OSError:
        return "Inconnu"


def scan_one_port(ip: str, port: int, timeout: float = 0.3) -> dict:
    """
    Scan un port TCP.
    Retourne un dict avec le résultat.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)

    start = time.perf_counter()
    try:
        result = sock.connect_ex((ip, port))
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)

        if result == 0:
            return {
                "port": port,
                "status": "open",
                "service": get_service_name(port),
                "response_time_ms": elapsed_ms,
            }

        return {
            "port": port,
            "status": "closed",
            "service": "",
            "response_time_ms": elapsed_ms,
        }
    except Exception:
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        return {
            "port": port,
            "status": "error",
            "service": "",
            "response_time_ms": elapsed_ms,
        }
    finally:
        sock.close()


def scan_ports(
    target: str,
    start_port: int = 1,
    end_port: int = 1024,
    timeout: float = 0.3,
    max_workers: int = 100,
) -> dict:
    """
    Scan multi-threadé d'une plage de ports.
    Retourne un dict complet avec résumé et détails.
    """
    ip = resolve_target(target)
    ports = range(start_port, end_port + 1)

    started_at = time.perf_counter()
    results = []

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {
            executor.submit(scan_one_port, ip, port, timeout): port
            for port in ports
        }

        for future in as_completed(futures):
            results.append(future.result())

    duration = round(time.perf_counter() - started_at, 2)
    results.sort(key=lambda item: item["port"])

    open_ports = [r for r in results if r["status"] == "open"]
    closed_ports = [r for r in results if r["status"] == "closed"]
    error_ports = [r for r in results if r["status"] == "error"]

    return {
        "target": target,
        "ip": ip,
        "start_port": start_port,
        "end_port": end_port,
        "duration": duration,
        "results": results,
        "open_ports": open_ports,
        "closed_count": len(closed_ports),
        "error_count": len(error_ports),
        "open_count": len(open_ports),
        "total_scanned": len(results),
    }