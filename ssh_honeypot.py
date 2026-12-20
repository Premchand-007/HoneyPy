import logging
from logging.handlers import RotatingFileHandler
import socket
import threading
import paramiko

# Constants
logging_format = logging.Formatter('%(asctime)s %(message)s')
SSH_BANNER = "SSH-2.0-MySSHServer_1.0"
PROMPT = b'corporate_jumpbox2$ '
# Keep this server.key a secret. Generate with:
# ssh-keygen -t rsa -b 2048 -m PEM -f server.key -N ""
HOST_KEY_FILE = 'server.key'

# Loggers
funnel_logger = logging.getLogger('FunnelLogger')
funnel_logger.setLevel(logging.INFO)
funnel_handler = RotatingFileHandler('audit.log', maxBytes=1_000_000, backupCount=4)
funnel_handler.setFormatter(logging_format)
funnel_logger.addHandler(funnel_handler)

cmd_logger = logging.getLogger('CmdLogger')
cmd_logger.setLevel(logging.INFO)
cmd_handler = RotatingFileHandler('cmd_audit.log', maxBytes=1_000_000, backupCount=4)
cmd_handler.setFormatter(logging_format)
cmd_logger.addHandler(cmd_handler)


# Emulated shell
HOME_DIR = '/home/corpuser1'
FAKE_FS = {
    '/': ['bin', 'etc', 'home', 'tmp', 'usr', 'var'],
    '/usr/local': ['jumpbox1.conf'],
    '/home/corpuser1': ['notes.txt'],
    '/etc': ['hostname', 'hosts', 'passwd', 'shadow'],
    '/tmp': [],
}
FAKE_FILES = {
    'jumpbox1.conf': 'host=10.0.2.15\r\nmode=bastion\r\nlog_level=info\r\n',
    'notes.txt': 'TODO: rotate jumpbox credentials\r\n',
    'hostname': 'jumpbox2\r\n',
    'passwd': 'root:x:0:0:root:/root:/bin/bash\r\ncorpuser1:x:1000:1000::/home/corpuser1:/bin/bash\r\n',
}


def resolve_path(cwd, target):
    if target in ('~', ''):
        return HOME_DIR
    if not target.startswith('/'):
        target = cwd.rstrip('/') + '/' + target
    parts = []
    for part in target.split('/'):
        if part in ('', '.'):
            continue
        if part == '..':
            if parts:
                parts.pop()
        else:
            parts.append(part)
    return '/' + '/'.join(parts)


def list_dir(cwd, args):
    flags = ''.join(a for a in args if a.startswith('-'))
    targets = [a for a in args if not a.startswith('-')]
    path = resolve_path(cwd, targets[0]) if targets else cwd

    if path not in FAKE_FS:
        return f"ls: cannot access '{targets[0]}': No such file or directory\r\n"

    names = sorted(FAKE_FS[path])
    if 'a' in flags:
        names = ['.', '..'] + names

    if 'l' in flags:
        lines = []
        for name in names:
            is_dir = name in ('.', '..') or resolve_path(path, name) in FAKE_FS
            mode = 'drwxr-xr-x' if is_dir else '-rw-r--r--'
            size = 4096 if is_dir else 128
            lines.append(f'{mode} 1 corpuser1 corpuser1 {size:>5} Dec 20 10:09 {name}')
        return f'total {len(lines) * 4}\r\n' + '\r\n'.join(lines) + '\r\n'

    return ('  '.join(names) + '\r\n') if names else ''


def run_command(cmd, state):
    parts = cmd.split()
    name = parts[0] if parts else ''
    args = parts[1:]

    if name == '':
        return ''
    if name == 'pwd':
        return state['cwd'] + '\r\n'
    if name == 'whoami':
        return 'corpuser1\r\n'
    if name == 'id':
        return 'uid=1000(corpuser1) gid=1000(corpuser1) groups=1000(corpuser1)\r\n'
    if name == 'hostname':
        return 'jumpbox2\r\n'
    if name == 'uname':
        if args and args[0] == '-a':
            return 'Linux jumpbox2 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux\r\n'
        return 'Linux\r\n'
    if name == 'echo':
        return ' '.join(args) + '\r\n'
    if name == 'ls':
        return list_dir(state['cwd'], args)
    if name == 'cd':
        target = resolve_path(state['cwd'], args[0] if args else '~')
        if target in FAKE_FS:
            state['cwd'] = target
            return ''
        return f'bash: cd: {args[0]}: No such file or directory\r\n'
    if name == 'cat':
        if not args:
            return ''
        filename = args[0].split('/')[-1]
        in_dir = filename in FAKE_FS.get(resolve_path(state['cwd'], '/'.join(args[0].split('/')[:-1]) or '.'), [])
        if in_dir and filename == 'shadow':
            return f'cat: {args[0]}: Permission denied\r\n'
        if in_dir and filename in FAKE_FILES:
            return FAKE_FILES[filename]
        return f'cat: {args[0]}: No such file or directory\r\n'
    return f'{name}: command not found\r\n'


def emulated_shell(channel, client_ip):
    channel.send(PROMPT)
    command = b""
    state = {'cwd': '/usr/local'}

    while True:
        char = channel.recv(1)
        if not char:
            break

        if char in (b'\x7f', b'\x08'):
            if command:
                command = command[:-1]
                channel.send(b'\b \b')
            continue

        if char not in (b'\r', b'\n'):
            command += char
            channel.send(char)
            continue

        cmd = command.strip().decode(errors="replace")
        command = b""
        channel.send(b'\r\n')

        if cmd:
            cmd_logger.info(f'Command {cmd!r} executed by {client_ip}')

        if cmd.split()[:1] == ['exit']:
            channel.send(b'Goodbye!\r\n')
            break

        channel.send(run_command(cmd, state).encode())
        channel.send(PROMPT)

    channel.close()


# SSH server interface
class Server(paramiko.ServerInterface):

    def __init__(self, client_ip, input_username=None, input_password=None):
        super().__init__()
        self.event = threading.Event()
        self.client_ip = client_ip
        self.input_username = input_username
        self.input_password = input_password

    def check_channel_request(self, kind, chanid):
        if kind == 'session':
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        funnel_logger.info(
            f'client {self.client_ip} attempted connection with '
            f'username: {username!r}, password: {password!r}'
        )
        if self.input_username is not None and self.input_password is not None:
            if username == self.input_username and password == self.input_password:
                return paramiko.AUTH_SUCCESSFUL
            return paramiko.AUTH_FAILED
        return paramiko.AUTH_SUCCESSFUL

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

    def check_channel_exec_request(self, channel, command):
        command = command.decode(errors="replace") if isinstance(command, bytes) else str(command)
        cmd_logger.info(f'Exec command {command!r} from {self.client_ip}')
        self.event.set()
        return True


def client_handle(client, addr, username, password, host_key):
    client_ip = addr[0]
    print(f"{client_ip} has connected to the server")
    transport = None

    try:
        transport = paramiko.Transport(client)
        transport.local_version = SSH_BANNER
        server = Server(client_ip=client_ip, input_username=username, input_password=password)

        transport.add_server_key(host_key)
        transport.start_server(server=server)

        channel = transport.accept(100)
        if channel is None:
            print("No channel was opened.")
            return

        server.event.wait(10)

        standard_banner = "Welcome to Ubuntu 22.04 LTS (Naruto Luffy Asta)!\r\n\r\n"
        channel.send(standard_banner.encode())
        emulated_shell(channel, client_ip=client_ip)

    except Exception as error:
        print(f"Error handling {client_ip}: {error!r}")
    finally:
        if transport is not None:
            try:
                transport.close()
            except Exception as error:
                print(error)
        client.close()


# Provision SSH-based honeypot
def honeypot(address, port, username, password):
    host_key = paramiko.RSAKey(filename=HOST_KEY_FILE)

    socks = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    socks.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    socks.bind((address, port))
    socks.listen(100)
    print(f"SSH server is listening on port: {port}")

    try:
        while True:
            try:
                client, addr = socks.accept()
                thread = threading.Thread(
                    target=client_handle,
                    args=(client, addr, username, password, host_key),
                    daemon=True,
                )
                thread.start()
            except OSError as error:
                print(error)
    finally:
        socks.close()


if __name__ == "__main__":
    honeypot('127.0.0.1', 2416, username=None, password=None)