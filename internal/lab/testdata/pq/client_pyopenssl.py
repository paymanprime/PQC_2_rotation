"""TLS client on OpenSSL 4.0 (pyOpenSSL). usage: CAFILE PORT [partial]

Prints 'ok <group>' or 'fail <reason>'. With 'partial', a trust anchor
need not be self-signed (X509_V_FLAG_PARTIAL_CHAIN)."""
import socket, sys
from OpenSSL import SSL, crypto

cafile, port = sys.argv[1], int(sys.argv[2])
ctx = SSL.Context(SSL.TLS_METHOD)
ctx.load_verify_locations(cafile)
ctx.set_verify(SSL.VERIFY_PEER, lambda conn, cert, errno, depth, ok: ok)
if len(sys.argv) > 3 and sys.argv[3] == "partial":
    ctx.get_cert_store().set_flags(crypto.X509StoreFlags.PARTIAL_CHAIN)
try:
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    s.settimeout(None)  # pyOpenSSL needs a blocking socket
    con = SSL.Connection(ctx, s)
    con.set_tlsext_host_name(b"svc.lab.test")
    con.set_connect_state()
    con.do_handshake()
    print("ok", con.get_group_name())
except Exception as e:  # noqa: BLE001
    print("fail", type(e).__name__, e)
