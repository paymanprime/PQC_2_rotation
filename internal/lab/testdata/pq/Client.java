// TLS client on the JDK's own TLS stack. usage: java Client.java CAFILE PORT
// Prints 'ok <protocol>' or 'fail <reason>'. The trust store is built in
// memory from the PEM file, one entry per certificate.
import java.io.FileInputStream;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import javax.net.ssl.*;

public class Client {
    public static void main(String[] a) throws Exception {
        try {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(null, null);
            int i = 0;
            for (Certificate c : CertificateFactory.getInstance("X.509").generateCertificates(new FileInputStream(a[0]))) {
                ks.setCertificateEntry("ca" + i++, c);
            }
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(ks);
            SSLContext ctx = SSLContext.getInstance("TLSv1.3");
            ctx.init(null, tmf.getTrustManagers(), null);
            SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket("127.0.0.1", Integer.parseInt(a[1]));
            SSLParameters p = s.getSSLParameters();
            p.setServerNames(java.util.List.of(new SNIHostName("svc.lab.test")));
            p.setEndpointIdentificationAlgorithm("HTTPS");
            s.setSSLParameters(p);
            s.setSoTimeout(10000);
            s.startHandshake();
            System.out.println("ok " + s.getSession().getProtocol());
            s.close();
        } catch (Exception e) {
            Throwable r = e;
            while (r.getCause() != null) r = r.getCause();
            System.out.println("fail " + e.getClass().getSimpleName() + ": " + r.getMessage());
        }
    }
}
