
import socket
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime


def scan_port(ip, port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)

            if s.connect_ex((ip, port)) == 0:
                try:
                    service = socket.getservbyport(port, "tcp")
                except OSError:
                    service = "Unknown"

                return port, service

    except OSError:
        pass

    return None


def scan_host(target):
    try:
        ip = socket.gethostbyname(target)
    except socket.gaierror:
        print(f"Invalid host: {target}")
        return

    print("\n" + "=" * 50)
    print(f"Target: {target}")
    print(f"IP Address: {ip}")
    print(f"Scan started: {datetime.now()}")
    print("=" * 50)

    open_ports = []

    with ThreadPoolExecutor(max_workers=100) as executor:
        results = executor.map(
            lambda port: scan_port(ip, port),
            range(1, 65536)
        )

        for result in results:
            if result:
                open_ports.append(result)

    print(f"\n{'Port':<12}{'Status':<12}{'Service'}")
    print("-" * 40)

    for port, service in open_ports:
        print(f"{port:<12}{'OPEN':<12}{service}")

    print(f"\nTotal open ports: {len(open_ports)}")
    print(f"Scan completed: {datetime.now()}")


def main():
    print("Cybersecurity Open Port Scanner")

    targets = input(
        "Enter authorized IP addresses or hostnames "
        "(separated by commas): "
    ).split(",")

    for target in targets:
        target = target.strip()

        if target:
            scan_host(target)


if __name__ == "__main__":
    main()
