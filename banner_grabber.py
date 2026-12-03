
import socket
from datetime import datetime


def grab_banner(ip, port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(3)
            s.connect((ip, port))

            print(f"\nPort {port}: OPEN")

            try:
                banner = s.recv(4096).decode(
                    "utf-8", errors="replace"
                ).strip()

                if banner:
                    print(f"Banner: {banner}")
                else:
                    print("Banner: No information received")

            except socket.timeout:
                print("Banner: No automatic banner received")

    except ConnectionRefusedError:
        print(f"\nPort {port}: CLOSED")

    except socket.timeout:
        print(f"\nPort {port}: Connection timed out")

    except OSError as e:
        print(f"\nPort {port}: Error - {e}")


def main():
    print("=" * 50)
    print("CYBERSECURITY BANNER GRABBER")
    print("=" * 50)

    target = input("Enter authorized IP address or hostname: ")

    try:
        ip = socket.gethostbyname(target)
    except socket.gaierror:
        print("Invalid hostname or IP address.")
        return

    try:
        ports = [
            int(port.strip())
            for port in input(
                "Enter ports separated by commas: "
            ).split(",")
        ]

        if any(port < 1 or port > 65535 for port in ports):
            print("Invalid port number.")
            return

    except ValueError:
        print("Please enter valid port numbers.")
        return

    print(f"\nTarget: {target}")
    print(f"IP Address: {ip}")
    print(f"Scan started: {datetime.now()}")

    for port in ports:
        grab_banner(ip, port)

    print("\n" + "=" * 50)
    print(f"Scan completed: {datetime.now()}")
    print("=" * 50)


if __name__ == "__main__":
    main()
