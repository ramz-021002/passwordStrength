package passwordstrength;

import java.util.Locale;
import java.util.Map;

/** Minimal JSON writer for {@link Result}, so the CLI stays dependency-free. */
final class Json {
    private Json() {
    }

    /** The password itself is deliberately not included; pattern tokens are, as they explain the score. */
    static String result(Result r, Long breachCount) {
        StringBuilder sb = new StringBuilder("{");
        sb.append("\"score\":").append(r.score());
        sb.append(",\"label\":").append(str(r.label()));
        sb.append(",\"length\":").append(r.length());
        sb.append(",\"guessesLog10\":").append(num(Math.log10(Math.max(r.guesses(), 1))));
        sb.append(",\"entropyBits\":").append(num(r.entropyBits()));
        sb.append(",\"crackTimes\":{");
        boolean first = true;
        for (Map.Entry<String, String> e : r.crackTimes().entrySet()) {
            if (!first) sb.append(',');
            sb.append(str(e.getKey())).append(':').append(str(e.getValue()));
            first = false;
        }
        sb.append("},\"patterns\":[");
        for (int k = 0; k < r.patterns().size(); k++) {
            Match m = r.patterns().get(k);
            if (k > 0) sb.append(',');
            sb.append("{\"pattern\":").append(str(m.pattern()))
                    .append(",\"start\":").append(m.i())
                    .append(",\"end\":").append(m.j())
                    .append(",\"token\":").append(str(m.token()))
                    .append(",\"guessesLog10\":").append(num(Math.log10(Math.max(m.guesses(), 1))));
            if (m.rank() > 0) sb.append(",\"rank\":").append(m.rank());
            if (m.leet()) sb.append(",\"leet\":true");
            sb.append('}');
        }
        sb.append("],\"warning\":").append(str(r.warning()));
        sb.append(",\"suggestions\":[");
        for (int k = 0; k < r.suggestions().size(); k++) {
            if (k > 0) sb.append(',');
            sb.append(str(r.suggestions().get(k)));
        }
        sb.append(']');
        if (breachCount != null) sb.append(",\"breachCount\":").append(breachCount);
        return sb.append('}').toString();
    }

    static String str(String s) {
        StringBuilder sb = new StringBuilder("\"");
        for (int k = 0; k < s.length(); k++) {
            char c = s.charAt(k);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
                }
            }
        }
        return sb.append('"').toString();
    }

    private static String num(double d) {
        return Double.isFinite(d) ? String.format(Locale.ROOT, "%.2f", d) : "null";
    }
}
