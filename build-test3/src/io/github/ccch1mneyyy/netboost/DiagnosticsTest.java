package io.github.ccch1mneyyy.netboost;

public class DiagnosticsTest {
    public static void main(String[] args) {
        long start = System.nanoTime();
        NetDiagnostics.LinkResult link = NetDiagnostics.measureLink("cellular");
        System.out.println(String.format("link %.1fms jitter %.1fms loss %.1f%% attempts=%d ok=%d doh=%.1fms dohOk=%s total=%.1fs",
                link.latencyMs, link.jitterMs, link.lossPercent, link.attempts, link.successes, link.dohMs, link.dohOk,
                (System.nanoTime() - start) / 1e9));
        for (String s : link.suggestions) System.out.println("  - " + s);
        if (link.successes == 0) throw new AssertionError("no successful probe");

        start = System.nanoTime();
        NetDiagnostics.SpeedResult speed = NetDiagnostics.speedTest();
        System.out.println(String.format("speed ok=%s %.2f Mbps bytes=%d ms=%d source=%s error=%s total=%.1fs",
                speed.ok, speed.mbps, speed.bytes, speed.ms, speed.source, speed.error,
                (System.nanoTime() - start) / 1e9));
        if (!speed.ok) throw new AssertionError("speed test failed: " + speed.error);
        System.out.println("DIAGNOSTICS TESTS PASSED");
    }
}
