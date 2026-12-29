# Which TLS 1.2 suites does each client setup accept? Servers and clients are local.
import os, socket, ssl, subprocess, sys, threading
PROBE, ADIGS = os.environ["PROBE"], os.environ["ADIGS"].split()
PROBES = os.environ["PROBES"].split()
def ossl(*a): subprocess.run(["openssl", *a], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
SUBJ = ["-subj", "/CN=dot.test", "-addext", "subjectAltName=DNS:dot.test", "-days", "9", "-nodes", "-x509"]
ossl("req", *SUBJ, "-newkey", "rsa:2048", "-keyout", "rsa.key", "-out", "rsa.pem")
ossl("req", *SUBJ, "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-keyout", "ec.key", "-out", "ec.pem")
ossl("dhparam", "-dsaparam", "-out", "dh.pem", "2048")
print("server:", ssl.OPENSSL_VERSION, flush=True)
class Server:
    def __init__(self, cert, cipher):
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(cert + ".pem", cert + ".key")
        if cipher:
            c.maximum_version = ssl.TLSVersion.TLSv1_2; c.set_ciphers(cipher + ":@SECLEVEL=1"); c.load_dh_params("dh.pem")
        else: c.minimum_version = ssl.TLSVersion.TLSv1_3
        self.c, self.log = c, []
        self.s = socket.create_server(("127.0.0.1", 0)); self.port = self.s.getsockname()[1]
        threading.Thread(target=self.run, daemon=True).start()
    def run(self):
        while True:
            try: f, _ = self.s.accept()
            except OSError: return
            threading.Thread(target=self.one, args=(f,), daemon=True).start()
    def one(self, f):
        try:
            f.settimeout(6); t = self.c.wrap_socket(f, server_side=True); self.log.append("OK %s %s" % (t.version(), t.cipher()[0]))
            t.recv(4096); t.close()
        except Exception as e: self.log.append("failed " + str(e)[:90])
def go(cmd):
    try: r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=25, stdin=subprocess.DEVNULL); return (r.stdout + r.stderr).strip().replace("\n", " ")[:110]
    except subprocess.TimeoutExpired: return "client timeout"
RES = {}
for label, cert, cipher in [
    ("TLS 1.3", "rsa", None),
    ("ECDHE-RSA AES-GCM 128", "rsa", "ECDHE-RSA-AES128-GCM-SHA256"),
    ("ECDHE-RSA AES-GCM 256", "rsa", "ECDHE-RSA-AES256-GCM-SHA384"),
    ("ECDHE-ECDSA AES-GCM 128", "ec", "ECDHE-ECDSA-AES128-GCM-SHA256"),
    ("ECDHE-RSA AES-CBC SHA256", "rsa", "ECDHE-RSA-AES128-SHA256"),
    ("ECDHE-RSA AES-CBC SHA1", "rsa", "ECDHE-RSA-AES128-SHA"),
    ("RSA key transport, GCM", "rsa", "AES128-GCM-SHA256"),
    ("RSA key transport, CBC", "rsa", "AES128-SHA256"),
    ("DHE-RSA AES-GCM 256", "rsa", "DHE-RSA-AES256-GCM-SHA384"),
    ("DHE-RSA AES-GCM 128", "rsa", "DHE-RSA-AES128-GCM-SHA256")]:
    sv = Server(cert, cipher); print("### server:", label, flush=True)
    for m in PROBES:
        n = len(sv.log); out = go([PROBE, m, str(sv.port)]); srv = sv.log[n:] or ["nothing arrived"]
        RES[label, m] = srv[-1].startswith("OK"); print("  %s   %s   | server: %s" % (m, out, srv[-1]), flush=True)
    for a in ADIGS:
        k = "old" if "old" in a else "new"; n = len(sv.log); out = go([a, "@dns+tls://127.0.0.1:%d" % sv.port, "+tries=1", "example.com"])
        srv = sv.log[n:] or ["nothing arrived: " + out]; RES[label, k] = any(x.startswith("OK") for x in srv); print("  c-ares %s: %s" % (k, srv[0]), flush=True)
    sv.s.close()
print("### end")
need = [("ECDHE-RSA AES-GCM 128", PROBES[0]), ("ECDHE-RSA AES-GCM 128", "old")]
for l in ("RSA key transport, GCM", "RSA key transport, CBC", "DHE-RSA AES-GCM 256", "DHE-RSA AES-GCM 128", "ECDHE-RSA AES-CBC SHA256", "ECDHE-RSA AES-CBC SHA1"):
    print("control: %-26s %s" % (l, "comparable" if RES[l, "old"] else "NOT comparable, this machine does not offer it at all"))
bad = [n for n in need if not RES.get(n)]
print("control: " + ("good" if not bad else "BAD, the result is not usable: %s" % bad)); sys.exit(bool(bad))
