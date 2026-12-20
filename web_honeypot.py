# Libraries
import logging
from logging.handlers import RotatingFileHandler

from flask import Flask, render_template, request

# Logging Format
logging_format = logging.Formatter('%(asctime)s %(message)s')

# HTTP Logger
funnel_logger = logging.getLogger('HTTPLogger')
funnel_logger.setLevel(logging.INFO)
funnel_handler = RotatingFileHandler('http_audits.log', maxBytes=1_000_000, backupCount=5)
funnel_handler.setFormatter(logging_format)
funnel_logger.addHandler(funnel_handler)


# Baseline honeypot
def web_honeypot(input_username="admin", input_password="password"):

    app = Flask(__name__)

    @app.route('/')
    def index():
        return render_template('wp-admin.html')

    @app.route('/wp-admin-login', methods=['POST'])
    def login():
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        ip_address = request.remote_addr

        funnel_logger.info(
            f'Client with IP Address: {ip_address} entered '
            f'Username: {username!r}, Password: {password!r}'
        )

        if username == input_username and password == input_password:
            return "You Are IN!"
        return "Invalid Username or Password. Please try again."

    return app


def run_web_honeypot(port=5000, input_username="admin", input_password="password", host="0.0.0.0"):
    app = web_honeypot(input_username, input_password)
    app.run(debug=False, port=port, host=host)