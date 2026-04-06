from my_web_port_scanner.scanner import scan_ports

def test_scan_localhost():
    results = scan_ports("127.0.0.1", 80, 81)
    assert isinstance(results, dict)
    assert "open_ports" in results