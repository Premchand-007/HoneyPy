# Libraries
import argparse

from ssh_honeypot import honeypot
from web_honeypot import run_web_honeypot


def main():
    parser = argparse.ArgumentParser(description="HoneyPy: SSH and HTTP honeypot")

    parser.add_argument('-a', '--address', type=str, required=True, help="IP address to bind to")
    parser.add_argument('-p', '--port', type=int, required=True, help="Port to listen on")
    parser.add_argument('-u', '--username', type=str, help="Username the honeypot accepts")
    parser.add_argument('-pw', '--password', type=str, help="Password the honeypot accepts")

    parser.add_argument('-s', '--ssh', action="store_true", help="Run the SSH honeypot")
    parser.add_argument('-w', '--http', action="store_true", help="Run the HTTP honeypot")

    args = parser.parse_args()

    try:
        if args.ssh:
            print("[-] Running SSH Honeypot...")
            honeypot(args.address, args.port, args.username, args.password)

        elif args.http:
            print("[-] Running HTTP Honeypot...")

            username = args.username or "admin"
            password = args.password or "password"

            print(f"Address: {args.address}, Port: {args.port}, Username: {username}")
            run_web_honeypot(args.port, username, password, host=args.address)

        else:
            print("[!] Choose a honeypot type: SSH (-s / --ssh) or HTTP (-w / --http).")

    except KeyboardInterrupt:
        print("\n Exiting HONEYPOT.... \n")


if __name__ == "__main__":
    main()