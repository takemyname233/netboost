package io.github.ccch1mneyyy.netboost;

import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URL;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import javax.net.ssl.HttpsURLConnection;

/** Pure-Java link measurements and a small download speed test. They run in
 *  the app process, which is excluded from our own VPN. */
public final class NetDiagnostics {
    private static final String[] TARGETS = {
            "api.deepseek.com", "registry.npmmirror.com", "223.5.5.5", "1.12.12.12"
    };
    private static final int[] PORTS = {443, 443, 443, 443};
    private static final int ROUNDS = 3;
    private static final int CONNECT_TIMEOUT_MS = 2500;

    private NetDiagnostics() {}

    public static final class LinkResult {
        public double latencyMs = -1;
        public double jitterMs = -1;
        public double lossPercent = -1;
        public int attempts;
        public int successes;
        public double dohMs = -1;
        public boolean dohOk;
        public final List<String> suggestions = new ArrayList<String>();
    }

    public static final class SpeedResult {
        public boolean ok;
        public double mbps;
        public long bytes;
        public long ms;
        public String source = "";
        public String error = "";
    }

    private static final class TargetResult {
        double[] samples = new double[ROUNDS];
        double median = -1;
        double mad = -1;
        TargetResult() { Arrays.fill(samples, -1); }
    }

    public static LinkResult measureLink(final String networkType) {
        final TargetResult[] results = new TargetResult[TARGETS.length];
        final Thread[] threads = new Thread[TARGETS.length];
        for (int i = 0; i < TARGETS.length; i++) {
            final int index = i;
            results[i] = new TargetResult();
            threads[i] = new Thread(new Runnable() {
                @Override public void run() { probeTarget(index, results[index]); }
            }, "netboost-probe-" + i);
            threads[i].setDaemon(true);
            threads[i].start();
        }
        for (Thread t : threads) {
            try { t.join(CONNECT_TIMEOUT_MS * ROUNDS + 3000L); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
        }

        LinkResult out = new LinkResult();
        List<Double> medians = new ArrayList<Double>();
        List<Double> mads = new ArrayList<Double>();
        int attempts = 0;
        int successes = 0;
        for (TargetResult r : results) {
            int ok = 0;
            for (double v : r.samples) {
                attempts++;
                if (v >= 0) { successes++; ok++; }
            }
            if (ok > 0) {
                medians.add(r.median);
                if (r.mad >= 0) mads.add(r.mad);
            }
        }
        out.attempts = attempts;
        out.successes = successes;
        if (medians.size() > 0) out.latencyMs = median(medians);
        if (mads.size() > 0) out.jitterMs = median(mads);
        out.lossPercent = attempts > 0 ? Math.round((attempts - successes) * 1000.0 / attempts) / 10.0 : -1;
        measureDoh(out);
        suggest(out, networkType);
        return out;
    }

    private static void probeTarget(int index, TargetResult result) {
        InetAddress address = null;
        try { address = InetAddress.getByName(TARGETS[index]); } catch (Exception ignored) {}
        double[] ok = new double[ROUNDS];
        int okCount = 0;
        for (int round = 0; round < ROUNDS; round++) {
            long start = System.nanoTime();
            Socket socket = null;
            try {
                if (address == null) throw new Exception("unresolved");
                socket = new Socket();
                socket.connect(new InetSocketAddress(address, PORTS[index]), CONNECT_TIMEOUT_MS);
                double ms = (System.nanoTime() - start) / 1000000.0;
                result.samples[round] = ms;
                ok[okCount++] = ms;
            } catch (Exception e) {
                result.samples[round] = -1;
            } finally {
                if (socket != null) { try { socket.close(); } catch (Exception ignored) {} }
            }
        }
        if (okCount > 0) {
            double[] values = Arrays.copyOf(ok, okCount);
            result.median = median(values);
            double[] deviations = new double[okCount];
            for (int i = 0; i < okCount; i++) deviations[i] = Math.abs(values[i] - result.median);
            result.mad = median(deviations);
        }
    }

    private static void measureDoh(LinkResult out) {
        for (int provider = 0; provider < 2; provider++) {
            try {
                byte[] query = DnsWire.buildQuery("www.baidu.com", DnsWire.TYPE_A, 0, 1232, false);
                DnsWire.Query parsed = DnsWire.parseQuery(query);
                long start = System.nanoTime();
                byte[] response = DohClient.query(provider, query, 2200, 2600);
                double first = (System.nanoTime() - start) / 1000000.0;
                if (DnsWire.parseResponse(response, 0, parsed) == null) continue;
                // The first DoH request pays DNS + TCP + TLS setup. Report the
                // warm connection cost that repeated app queries actually see.
                double steady = first;
                try {
                    long secondStart = System.nanoTime();
                    byte[] second = DohClient.query(provider, query, 2200, 2600);
                    double secondMs = (System.nanoTime() - secondStart) / 1000000.0;
                    if (DnsWire.parseResponse(second, 0, parsed) != null) steady = secondMs;
                } catch (Exception ignored) {}
                out.dohMs = steady;
                out.dohOk = true;
                return;
            } catch (Exception ignored) {}
        }
    }

    private static void suggest(LinkResult out, String networkType) {
        if (out.successes == 0) {
            out.suggestions.add("探测目标都不可达：先检查 Wi-Fi/移动数据或是否被 VPN、代理阻断。");
        } else {
            if (out.latencyMs >= 120) {
                out.suggestions.add(String.format("延迟偏高（%.0f ms）。%s", out.latencyMs, radioAdvice(networkType)));
            }
            if (out.jitterMs >= 35) {
                out.suggestions.add(String.format("延迟波动大（抖动 %.0f ms）。%s", out.jitterMs, congestionAdvice(networkType)));
            }
            if (out.lossPercent >= 6) {
                out.suggestions.add(String.format("连接失败率 %.1f%%：链路可能丢包或信号弱，建议换网后重测。", out.lossPercent));
            }
            if (out.suggestions.isEmpty()) out.suggestions.add("链路质量良好。");
        }
        if (!out.dohOk) {
            out.suggestions.add("加密 DNS 本次不可用；开启 DNS 加速时会自动回退到普通 DNS。");
        } else if (out.dohMs >= 500) {
            out.suggestions.add(String.format("加密 DNS 响应较慢（%.0f ms）。可尝试切换网络，或关闭系统 Private DNS 的“指定主机名”模式。", out.dohMs));
        }
        while (out.suggestions.size() > 4) out.suggestions.remove(out.suggestions.size() - 1);
    }

    private static String radioAdvice(String networkType) {
        if ("wifi".equals(networkType)) return "靠近路由器，优先 5GHz；2.4GHz 可选 1/6/11 信道。";
        if ("cellular".equals(networkType)) return "挪到窗边或开阔处；Wi-Fi 可用时优先切到 Wi-Fi。";
        return "切换 Wi-Fi 或移动网络后再试。";
    }

    private static String congestionAdvice(String networkType) {
        if ("wifi".equals(networkType)) return "可能是 Wi-Fi 信道拥挤：优先 5GHz，并远离微波炉、蓝牙干扰。";
        if ("cellular".equals(networkType)) return "移动网络波动大：换个位置或切到 Wi-Fi 再试。";
        return "关闭后台下载、视频和热点后再测。";
    }

    public static SpeedResult speedTest() {
        SpeedResult first = download("npmmirror", "https://registry.npmmirror.com/typescript/-/typescript-5.7.3.tgz", "bytes=0-1499999");
        if (first.ok && first.bytes >= 200000) return first;
        SpeedResult second = download("Cloudflare", "https://speed.cloudflare.com/__down?bytes=1500000", null);
        return second.ok ? second : (first.ok ? first : second);
    }

    private static SpeedResult download(String source, String urlText, String range) {
        SpeedResult out = new SpeedResult();
        out.source = source;
        HttpsURLConnection conn = null;
        InputStream in = null;
        try {
            long start = System.nanoTime();
            long deadline = start + 6500000000L;
            URL url = new URL(urlText);
            conn = (HttpsURLConnection) url.openConnection();
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(6000);
            conn.setInstanceFollowRedirects(true);
            conn.setUseCaches(false);
            conn.setRequestProperty("Accept-Encoding", "identity");
            conn.setRequestProperty("Cache-Control", "no-cache");
            if (range != null) conn.setRequestProperty("Range", range);
            int code = conn.getResponseCode();
            if (code != HttpURLConnection.HTTP_OK && code != 206) throw new Exception("HTTP " + code);
            in = conn.getInputStream();
            byte[] buf = new byte[16384];
            long bytes = 0;
            int n;
            while ((n = in.read(buf)) != -1) {
                bytes += n;
                if (bytes >= 1500000L || System.nanoTime() >= deadline) break;
            }
            long elapsed = Math.max(1, (System.nanoTime() - start) / 1000000L);
            out.bytes = bytes;
            out.ms = elapsed;
            out.mbps = (bytes * 8.0 / 1000000.0) / (elapsed / 1000.0);
            out.ok = bytes >= 64000L;
            if (!out.ok) out.error = "只下载到 " + bytes + " 字节";
            return out;
        } catch (Exception e) {
            out.error = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            return out;
        } finally {
            if (in != null) { try { in.close(); } catch (Exception ignored) {} }
            if (conn != null) { try { conn.disconnect(); } catch (Exception ignored) {} }
        }
    }

    public static double median(double[] values) {
        double[] copy = Arrays.copyOf(values, values.length);
        Arrays.sort(copy);
        int n = copy.length;
        if (n == 0) return -1;
        return n % 2 == 1 ? copy[n / 2] : (copy[n / 2 - 1] + copy[n / 2]) / 2.0;
    }

    private static double median(List<Double> values) {
        double[] arr = new double[values.size()];
        for (int i = 0; i < arr.length; i++) arr[i] = values.get(i);
        return median(arr);
    }
}
