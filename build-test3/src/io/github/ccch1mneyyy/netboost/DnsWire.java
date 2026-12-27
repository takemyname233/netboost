package io.github.ccch1mneyyy.netboost;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/** Minimal DNS wire-format support used by the on-device resolver and tests. */
public final class DnsWire {
    public static final int TYPE_A = 1;
    public static final int TYPE_CNAME = 5;
    public static final int TYPE_AAAA = 28;
    public static final int TYPE_OPT = 41;
    public static final int CLASS_IN = 1;

    public static final int RCODE_NOERROR = 0;
    public static final int RCODE_FORMERR = 1;
    public static final int RCODE_SERVFAIL = 2;
    public static final int RCODE_NXDOMAIN = 3;
    public static final int RCODE_REFUSED = 5;

    private DnsWire() {}

    public static final class Question {
        public String name;
        public int type;
        public int clazz;
        public int start;
        public int end;
    }

    public static final class Query {
        public int id;
        public int flags;
        public Question question;
        public int questionEnd;
        public boolean rd;
        public boolean cd;
        public boolean hasOpt;
        public boolean doBit;
        public int udpPayloadSize = 512;
    }

    public static final class Response {
        public int id;
        public int flags;
        public int rcode;
        public int minTtl = -1;
        public int answerCount;
    }

    private static final class Name {
        String value;
        int end;
    }

    public static String normalizeName(String name) {
        if (name == null) return "";
        String s = name.toLowerCase(Locale.US);
        if (s.endsWith(".")) s = s.substring(0, s.length() - 1);
        return s;
    }

    private static int u8(byte[] b, int p) {
        return b[p] & 0xff;
    }

    private static int u16(byte[] b, int p) {
        return ((b[p] & 0xff) << 8) | (b[p + 1] & 0xff);
    }

    private static long u32(byte[] b, int p) {
        return ((long) (b[p] & 0xff) << 24) | ((long) (b[p + 1] & 0xff) << 16)
                | ((long) (b[p + 2] & 0xff) << 8) | (long) (b[p + 3] & 0xff);
    }

    private static Name readName(byte[] buf, int off) {
        StringBuilder out = new StringBuilder();
        int pos = off;
        int end = -1;
        int jumps = 0;
        boolean first = true;
        while (true) {
            if (pos < 0 || pos >= buf.length) throw new IllegalArgumentException("bad DNS name");
            int len = buf[pos] & 0xff;
            if (len == 0) {
                if (end < 0) end = pos + 1;
                break;
            }
            if ((len & 0xc0) == 0xc0) {
                if (pos + 1 >= buf.length) throw new IllegalArgumentException("bad DNS pointer");
                int ptr = ((len & 0x3f) << 8) | (buf[pos + 1] & 0xff);
                if (end < 0) end = pos + 2;
                if (ptr >= buf.length) throw new IllegalArgumentException("bad DNS pointer");
                pos = ptr;
                if (++jumps > 32) throw new IllegalArgumentException("DNS pointer loop");
                continue;
            }
            if ((len & 0xc0) != 0) throw new IllegalArgumentException("bad DNS label type");
            if (pos + 1 + len > buf.length) throw new IllegalArgumentException("truncated DNS label");
            if (!first) out.append('.');
            first = false;
            out.append(new String(buf, pos + 1, len, StandardCharsets.US_ASCII));
            pos += 1 + len;
        }
        Name n = new Name();
        n.value = out.toString();
        n.end = end;
        return n;
    }

    private static int skipRr(byte[] buf, int off, int section, int[] minTtl) {
        Name owner = readName(buf, off);
        int p = owner.end;
        if (p + 10 > buf.length) throw new IllegalArgumentException("truncated DNS RR");
        int type = u16(buf, p);
        long ttl = u32(buf, p + 4);
        int rdlen = u16(buf, p + 8);
        int end = p + 10 + rdlen;
        if (end > buf.length || end < p + 10) throw new IllegalArgumentException("truncated DNS rdata");
        if (type != TYPE_OPT && section < 2) {
            if (minTtl[0] < 0 || ttl < minTtl[0]) minTtl[0] = (int) Math.min(Integer.MAX_VALUE, ttl);
        }
        return end;
    }

    /** Returns null for anything that is not a single standard question query. */
    public static Query parseQuery(byte[] buf) {
        if (buf == null || buf.length < 12) return null;
        try {
            int flags = u16(buf, 2);
            if ((flags & 0x8000) != 0) return null;
            if (((flags >> 11) & 0xf) != 0) return null;
            if (u16(buf, 4) != 1) return null;
            Query q = new Query();
            q.id = u16(buf, 0);
            q.flags = flags;
            q.rd = (flags & 0x0100) != 0;
            q.cd = (flags & 0x0010) != 0;
            int p = 12;
            Name n = readName(buf, p);
            Question question = new Question();
            question.name = normalizeName(n.value);
            question.start = p;
            question.end = n.end + 4;
            if (question.end > buf.length) return null;
            question.type = u16(buf, n.end);
            question.clazz = u16(buf, n.end + 2);
            q.question = question;
            q.questionEnd = question.end;
            p = question.end;
            int an = u16(buf, 6);
            int ns = u16(buf, 8);
            int ar = u16(buf, 10);
            if (an > 256 || ns > 256 || ar > 256) return null;
            int[] ignored = {-1};
            for (int i = 0; i < an; i++) p = skipRr(buf, p, 2, ignored);
            for (int i = 0; i < ns; i++) p = skipRr(buf, p, 2, ignored);
            for (int i = 0; i < ar; i++) {
                Name owner = readName(buf, p);
                int x = owner.end;
                if (x + 10 > buf.length) return null;
                int type = u16(buf, x);
                int klass = u16(buf, x + 2);
                long ttl = u32(buf, x + 4);
                int rdlen = u16(buf, x + 8);
                int end = x + 10 + rdlen;
                if (end > buf.length) return null;
                if (type == TYPE_OPT) {
                    q.hasOpt = true;
                    q.udpPayloadSize = klass >= 512 ? Math.min(4096, klass) : 512;
                    q.doBit = (ttl & 0x8000L) != 0;
                }
                p = end;
            }
            return q;
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** Validates a response and matches it to the query's question. */
    public static Response parseResponse(byte[] buf, int expectedId, Query query) {
        if (buf == null || buf.length < 12 || query == null) return null;
        try {
            int flags = u16(buf, 2);
            if ((flags & 0x8000) == 0) return null;
            if (((flags >> 11) & 0xf) != 0) return null;
            if ((flags & 0x0200) != 0) return null; // truncated answers are not accepted
            if (u16(buf, 0) != (expectedId & 0xffff)) return null;
            if (u16(buf, 4) != 1) return null;
            int rcode = flags & 0xf;
            if (rcode != RCODE_NOERROR && rcode != RCODE_NXDOMAIN) return null;
            int p = 12;
            Name n = readName(buf, p);
            p = n.end;
            if (p + 4 > buf.length) return null;
            int qt = u16(buf, p);
            int qc = u16(buf, p + 2);
            if (!normalizeName(n.value).equals(query.question.name) || qt != query.question.type || qc != query.question.clazz) return null;
            p += 4;
            int an = u16(buf, 6);
            int ns = u16(buf, 8);
            int ar = u16(buf, 10);
            if (an > 512 || ns > 512 || ar > 512) return null;
            int[] minTtl = {-1};
            for (int i = 0; i < an; i++) p = skipRr(buf, p, 0, minTtl);
            for (int i = 0; i < ns; i++) p = skipRr(buf, p, 1, minTtl);
            for (int i = 0; i < ar; i++) p = skipRr(buf, p, 2, minTtl);
            Response r = new Response();
            r.id = u16(buf, 0);
            r.flags = flags;
            r.rcode = rcode;
            r.answerCount = an;
            r.minTtl = minTtl[0];
            return r;
        } catch (RuntimeException e) {
            return null;
        }
    }

    public static String cacheKey(Query q) {
        return q.question.name + "|" + q.question.type + "|" + q.question.clazz + "|" + (q.doBit ? "1" : "0");
    }

    public static byte[] setId(byte[] message, int id) {
        byte[] out = new byte[message.length];
        System.arraycopy(message, 0, out, 0, message.length);
        out[0] = (byte) ((id >> 8) & 0xff);
        out[1] = (byte) (id & 0xff);
        return out;
    }

    private static byte[] headerPlusQuestion(byte[] query, Query q, int flags) {
        int end = q == null ? 12 : q.questionEnd;
        byte[] out = new byte[end];
        System.arraycopy(query, 0, out, 0, Math.min(end, query.length));
        int qd = q == null ? 0 : 1;
        out[2] = (byte) (flags >> 8);
        out[3] = (byte) flags;
        out[4] = (byte) (qd >> 8);
        out[5] = (byte) qd;
        out[6] = 0; out[7] = 0; out[8] = 0; out[9] = 0; out[10] = 0; out[11] = 0;
        return out;
    }

    public static byte[] makeErrorResponse(byte[] query, Query q, int rcode) {
        int qflags = query.length >= 4 ? u16(query, 2) : 0;
        int flags = 0x8000 | (qflags & 0x7800) | (qflags & 0x0100) | 0x0080 | (qflags & 0x0010) | (rcode & 0xf);
        return headerPlusQuestion(query, q, flags);
    }

    public static byte[] makeTruncatedResponse(byte[] query, Query q) {
        int qflags = query.length >= 4 ? u16(query, 2) : 0;
        int flags = 0x8000 | 0x0200 | (qflags & 0x7800) | (qflags & 0x0100) | 0x0080 | (qflags & 0x0010);
        return headerPlusQuestion(query, q, flags);
    }

    private static void writeName(ByteArrayOutputStream out, String name) {
        String bare = normalizeName(name);
        if (bare.length() == 0) {
            out.write(0);
            return;
        }
        String[] labels = bare.split("\\.");
        for (String label : labels) {
            byte[] bytes = label.getBytes(StandardCharsets.US_ASCII);
            if (bytes.length == 0 || bytes.length > 63) throw new IllegalArgumentException("bad label");
            out.write(bytes.length);
            out.write(bytes, 0, bytes.length);
        }
        out.write(0);
    }

    /** Helper for diagnostics, tests and probes. The app normally forwards client queries. */
    public static byte[] buildQuery(String name, int type, int id, int udpSize, boolean doBit) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write((id >> 8) & 0xff);
        out.write(id & 0xff);
        out.write(0x01);
        out.write(0x00);
        out.write(0); out.write(1);
        out.write(0); out.write(0);
        out.write(0); out.write(0);
        out.write(0); out.write(udpSize > 0 ? 1 : 0);
        writeName(out, name);
        out.write((type >> 8) & 0xff);
        out.write(type & 0xff);
        out.write(0);
        out.write(1);
        if (udpSize > 0) {
            out.write(0); // root owner name
            out.write(0);
            out.write(41);
            out.write((udpSize >> 8) & 0xff);
            out.write(udpSize & 0xff);
            out.write(doBit ? 0x00 : 0x00);
            out.write(0x00);
            out.write(doBit ? 0x80 : 0x00);
            out.write(0x00);
            out.write(0);
            out.write(0);
        }
        return out.toByteArray();
    }
}
