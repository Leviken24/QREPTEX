"""Run throw-away nginx instances on loopback."""
import os, shutil, signal, socket, subprocess, tempfile, time

NGINX = os.environ.get("QRYPTEX_NGINX", "/opt/nginx/sbin/nginx")


def free_ports(n):
    ss = []
    for _ in range(n):
        s = socket.socket(); s.bind(("127.0.0.1", 0)); ss.append(s)
    p = [s.getsockname()[1] for s in ss]
    for s in ss:
        s.close()
    return p


def make_cert(d):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                    "-nodes", "-days", "30", "-subj", "/CN=localhost", "-keyout", d + "/k.pem",
                    "-out", d + "/c.pem"], check=True, capture_output=True)


class Nginx:
    """with Nginx(http_body) as n: ...   `{dir}` in the body expands to the scratch directory."""

    def __init__(self, body, binary=None):
        self.bin, self.body = binary or NGINX, body

    def __enter__(self):
        self.d = tempfile.mkdtemp(prefix="qryptex-")
        try:
            make_cert(self.d)
            os.makedirs(self.d + "/logs")
            with open(self.d + "/nginx.conf", "w") as f:
                f.write("daemon off; worker_processes 1; worker_rlimit_nofile 65535; pid {d}/pid; "
                        "error_log {d}/error.log info;\nevents {{ worker_connections 16384; }}\n"
                        "http {{\naccess_log off;\n{b}\n}}\n".format(d=self.d, b=self.body.replace("{dir}", self.d)))
            base = [self.bin, "-p", self.d, "-c", self.d + "/nginx.conf"]
            t = subprocess.run(base + ["-t"], capture_output=True, text=True)
            if t.returncode:
                raise ValueError(t.stderr.strip()[-600:])
            self.p = subprocess.Popen(base, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for _ in range(200):
                if os.path.exists(self.d + "/pid") and os.path.getsize(self.d + "/pid"):
                    break
                if self.p.poll() is not None:
                    raise ValueError("nginx exited: " + open(self.d + "/error.log").read()[-600:])
                time.sleep(0.02)
            time.sleep(0.05)
        except BaseException:
            shutil.rmtree(self.d, ignore_errors=True)
            raise
        return self

    def __exit__(self, *a):
        self.p.send_signal(signal.SIGTERM)
        try:
            self.p.wait(5)
        except subprocess.TimeoutExpired:
            self.p.kill(); self.p.wait()
        shutil.rmtree(self.d, ignore_errors=True)
