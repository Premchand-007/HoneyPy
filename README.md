# Honeypot

A lightweight honeypot written in Python with two modes:

- **SSH honeypot** (Paramiko): fake Ubuntu-style shell that logs login attempts and every command typed.
- **HTTP honeypot** (Flask): fake WordPress admin login page that logs submitted credentials.

> **Ethical use:** deploy only on systems and networks you own or are explicitly authorised to use.

## Setup

```bash
git clone https://github.com/Premchand-007/Honeypot.git
cd honeypy
pip install -r requirements.txt
ssh-keygen -t rsa -b 2048 -m PEM -f server.key -N ""
```

The SSH honeypot needs `server.key`. It is git-ignored; never commit it.

## Usage

```bash
python honeypy.py -a 127.0.0.1 -p 2416 -s
python honeypy.py -a 0.0.0.0 -p 5000 -w
```

| Flag                | Description                              |
| ------------------- | ---------------------------------------- |
| `-a`, `--address`   | IP address to bind to                    |
| `-p`, `--port`      | Port to listen on                        |
| `-u`, `--username`  | Username the honeypot accepts (optional) |
| `-pw`, `--password` | Password the honeypot accepts (optional) |
| `-s`, `--ssh`       | Run the SSH honeypot                     |
| `-w`, `--http`      | Run the HTTP honeypot                    |

With no username and password, the SSH honeypot accepts any login. The HTTP honeypot defaults to `admin` / `password`.

## Logs

| File              | Contents                                    |
| ----------------- | ------------------------------------------- |
| `audit.log`       | SSH login attempts (IP, username, password) |
| `cmd_audit.log`   | Commands typed in the fake SSH shell        |
| `http_audits.log` | HTTP login attempts                         |

Logs hold captured credentials and IP addresses, so they are git-ignored.

## Project structure

```
honeypy/
├── honeypy.py
├── ssh_honeypot.py
├── web_honeypot.py
├── templates/
│   └── wp-admin.html
├── requirements.txt
└── README.md
```
