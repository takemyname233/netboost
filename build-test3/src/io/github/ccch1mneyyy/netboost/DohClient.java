package io.github.ccch1mneyyy.netboost;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;

import javax.net.ssl.HttpsURLConnection;

/** DNS-over-HTTPS POST transport. The app is excluded from its own VPN, so the
 *  underlying OS resolver is used for these provider hostnames. */
public final class DohClient {
    public static final String[] PROVIDER_HOSTS = {"dns.alidns.com", "doh.pub"};
    public static final String[] PROVIDER_PATHS = {"/dns-query", "/dns-query"};

    private DohClient() {}

    public static byte[] query(int providerIndex, byte[] query, int connectTimeoutMs, int readTimeoutMs) throws IOException {
        if (providerIndex < 0 || providerIndex >= PROVIDER_HOSTS.length) throw new IOException("bad provider");
        String urlText = "https://" + PROVIDER_HOSTS[providerIndex] + PROVIDER_PATHS[providerIndex];
        HttpsURLConnection conn = null;
        boolean success = false;
        try {
            URL url = new URL(urlText);
            conn = (HttpsURLConnection) url.openConnection();
            conn.setConnectTimeout(connectTimeoutMs);
            conn.setReadTimeout(readTimeoutMs);
            conn.setInstanceFollowRedirects(false);
            conn.setUseCaches(false);
            conn.setDoOutput(true);
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Content-Type", "application/dns-message");
            conn.setRequestProperty("Accept", "application/dns-message");
            conn.setRequestProperty("Accept-Encoding", "identity");
            conn.setRequestProperty("Cache-Control", "no-cache");
            conn.setRequestProperty("Connection", "keep-alive");
            conn.setFixedLengthStreamingMode(query.length);
            OutputStream out = conn.getOutputStream();
            try {
                out.write(query);
                out.flush();
            } finally {
                try { out.close(); } catch (IOException ignored) {}
            }
            int code = conn.getResponseCode();
            if (code != HttpURLConnection.HTTP_OK) {
                throw new IOException("DoH HTTP " + code);
            }
            InputStream in = conn.getInputStream();
            try {
                ByteArrayOutputStream bytes = new ByteArrayOutputStream(1024);
                byte[] buf = new byte[4096];
                int n;
                while ((n = in.read(buf)) != -1) {
                    if (bytes.size() + n > 65535) throw new IOException("DoH response too large");
                    bytes.write(buf, 0, n);
                }
                success = true;
                return bytes.toByteArray();
            } finally {
                try { in.close(); } catch (IOException ignored) {}
            }
        } finally {
            // On success leave the socket in the implementation's keep-alive
            // pool so the next DoH query skips TCP/TLS setup. Only failures are
            // forcibly disconnected.
            if (conn != null && !success) {
                try { conn.disconnect(); } catch (Exception ignored) {}
            }
        }
    }
}
