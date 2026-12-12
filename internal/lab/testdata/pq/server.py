"""A TLS 1.3 server on OpenSSL 4.0 (through pyOpenSSL) for the ML-DSA lab.

usage: python3 -I server.py CHAIN.pem KEY.pem PORT

Serves until killed; answers each connection with an HTTP 204. Errors go to
stderr, one line per failed handshake, so the test can read the server's
view of a refusal.
"""
import socket, sys
from OpenSSL import SSL

chain, key, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
ctx = SSL.Context(SSL.TLS_METHOD)
ctx.set_min_proto_version(SSL.TLS1_3_VERSION)
ctx.use_certificate_chain_file(chain)
ctx.use_privatekey_file(key)
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen(16)
print("ready", flush=True)
while True:
    c, _ = s.accept()
    con = SSL.Connection(ctx, c)
    con.set_accept_state()
    try:
        con.do_handshake()
        try:
            con.recv(4096)
        except SSL.Error:
            pass
        con.sendall(b"HTTP/1.0 204 No Content\r\n\r\n")
        con.shutdown()
    except Exception as e:  # noqa: BLE001 - report every refusal
        print("server-error", type(e).__name__, e, file=sys.stderr, flush=True)
    c.close()
