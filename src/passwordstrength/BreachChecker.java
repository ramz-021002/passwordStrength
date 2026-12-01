package passwordstrength;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.Locale;

/**
 * Checks a password against the Have I Been Pwned breach corpus using k-anonymity:
 * only the first 5 hex characters of the SHA-1 hash leave this machine, never the password.
 */
public final class BreachChecker {
    private static final String ENDPOINT = "https://api.pwnedpasswords.com/range/";

    private BreachChecker() {
    }

    /** @return how many times the password appears in known breaches (0 = not found). */
    public static long timesPwned(String password) throws IOException, InterruptedException {
        String sha1 = sha1Hex(password);
        String prefix = sha1.substring(0, 5), suffix = sha1.substring(5);

        HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
        HttpRequest request = HttpRequest.newBuilder(URI.create(ENDPOINT + prefix))
                .timeout(Duration.ofSeconds(10))
                .header("Add-Padding", "true")           // hides the true result size from observers
                .header("User-Agent", "passwordstrength-java")
                .GET().build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != 200) {
            throw new IOException("Breach service returned HTTP " + response.statusCode());
        }
        for (String line : response.body().split("\\r?\\n")) {
            int colon = line.indexOf(':');
            if (colon > 0 && line.substring(0, colon).equalsIgnoreCase(suffix)) {
                return Long.parseLong(line.substring(colon + 1).trim());
            }
        }
        return 0;
    }

    static String sha1Hex(String s) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-1").digest(s.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : digest) sb.append(String.format("%02X", b));
            return sb.toString().toUpperCase(Locale.ROOT);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
