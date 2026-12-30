"""Disposable HTTPS fixture. Only run in a GitHub-hosted test VM."""
import http.server
import json
import ssl
import sys


class Echo(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        record = dict(method=self.command, path=self.path, host=self.headers.get("Host"),
                      cookie=self.headers.get("Cookie"),
                      body=self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        with open(sys.argv[1] + "/received.jsonl", "a") as out:
            print(json.dumps(record), file=out)
        self.send_response(200)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(b"ok")

    do_HEAD = do_POST = do_DELETE = do_GET


def context(name):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(sys.argv[1] + "/" + name + ".crt", sys.argv[1] + "/" + name + ".key")
    return ctx


trusted = context("guard")
untrusted = context("untrusted")


def select_cert(sock, hostname, initial):
    if hostname == "untrusted.test":
        sock.context = untrusted


trusted.sni_callback = select_cert
server = http.server.HTTPServer(("93.184.216.34", 443), Echo)
server.socket = trusted.wrap_socket(server.socket, server_side=True)
server.serve_forever()
