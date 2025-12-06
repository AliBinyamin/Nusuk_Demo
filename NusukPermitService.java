import java.io.FileWriter;
import java.io.IOException;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.*;

public class NusukPermitService {

    // In-memory "database"
    private static final Set<String> ALLOWED_RITUALS = new HashSet<>(Arrays.asList("tawaf", "saee", "arafat", "mina"));

    private static final Map<String, String> TOKENS = new HashMap<>();
    private static final Set<String> REVOKED_TOKENS = new HashSet<>();
    private static final List<Map<String, String>> PERMITS = new ArrayList<>();
    private static final Map<String, List<Long>> RATE_LIMITS = new HashMap<>();

    static {
        TOKENS.put("valid_token_1", "pilgrim_001");
        TOKENS.put("valid_token_2", "pilgrim_002");
    }

    // ---------- Core DTOs ----------

    private static class ApiResponse {
        String status;
        String message;
        Map<String, String> permit;

        @Override
        public String toString() {
            StringBuilder sb = new StringBuilder();
            sb.append("{\n");
            sb.append("  \"status\": \"").append(status).append("\"");
            if (message != null) {
                sb.append(",\n  \"message\": \"").append(message).append("\"");
            }
            if (permit != null) {
                sb.append(",\n  \"permit\": ").append(mapToJson(permit));
            }
            sb.append("\n}");
            return sb.toString();
        }
    }

    private static class AuthResult {
        boolean ok;
        String userId;
        String message;
    }

    private static class ValidationResult {
        boolean ok;
        String message;
    }

    // ---------- Helpers ----------

    private static void logEvent(String action, String userId, String status, String detail) {
        String ts = DateTimeFormatter.ISO_INSTANT.format(Instant.now());
        String safeUser = (userId == null ? "null" : userId);

        String jsonLine = String.format(
                "{\"ts\":\"%s\",\"action\":\"%s\",\"user_id\":\"%s\",\"status\":\"%s\",\"detail\":\"%s\"}",
                ts, action, safeUser, status, escape(detail));

        System.out.println(jsonLine);

        try (FileWriter fw = new FileWriter("audit.log", true)) {
            fw.write(jsonLine + System.lineSeparator());
        } catch (IOException e) {
            // Audit failure should not crash the service
        }
    }

    private static String escape(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private static String mapToJson(Map<String, String> map) {
        StringBuilder sb = new StringBuilder();
        sb.append("{");
        boolean first = true;
        for (Map.Entry<String, String> e : map.entrySet()) {
            if (!first)
                sb.append(", ");
            sb.append("\"").append(e.getKey()).append("\": ");
            sb.append("\"").append(escape(e.getValue())).append("\"");
            first = false;
        }
        sb.append("}");
        return sb.toString();
    }

    // ---------- Security logic ----------

    private static AuthResult verifyToken(String token) {
        AuthResult result = new AuthResult();

        if (token == null || token.isEmpty()) {
            result.ok = false;
            result.message = "Missing token";
            return result;
        }
        if (REVOKED_TOKENS.contains(token)) {
            result.ok = false;
            result.message = "Token revoked";
            return result;
        }
        String userId = TOKENS.get(token);
        if (userId == null) {
            result.ok = false;
            result.message = "Unknown token";
            return result;
        }

        result.ok = true;
        result.userId = userId;
        result.message = "ok";
        return result;
    }

    private static ValidationResult validatePermitRequest(Map<String, String> body) {
        ValidationResult res = new ValidationResult();

        if (body == null) {
            res.ok = false;
            res.message = "Invalid request body";
            return res;
        }

        if (!body.containsKey("ritual")) {
            res.ok = false;
            res.message = "Missing field: ritual";
            return res;
        }
        if (!body.containsKey("date")) {
            res.ok = false;
            res.message = "Missing field: date";
            return res;
        }

        String ritual = body.get("ritual");
        if (ritual == null)
            ritual = "";
        ritual = ritual.toLowerCase(Locale.ROOT);

        if (!ALLOWED_RITUALS.contains(ritual)) {
            res.ok = false;
            res.message = "Invalid ritual type";
            return res;
        }

        String dateStr = body.get("date");
        try {
            LocalDate.parse(dateStr); // expects ISO-8601: YYYY-MM-DD
        } catch (DateTimeParseException ex) {
            res.ok = false;
            res.message = "Invalid date format, expected YYYY-MM-DD";
            return res;
        }

        res.ok = true;
        res.message = "ok";
        return res;
    }

    private static boolean checkRateLimit(String userId, int limitPerMinute) {
        long now = System.currentTimeMillis();
        List<Long> history = RATE_LIMITS.get(userId);
        if (history == null) {
            history = new ArrayList<>();
            RATE_LIMITS.put(userId, history);
        }

        long windowMs = 60_000L;
        List<Long> filtered = new ArrayList<>();
        for (Long t : history) {
            if (now - t <= windowMs)
                filtered.add(t);
        }
        filtered.add(now);
        RATE_LIMITS.put(userId, filtered);

        return filtered.size() <= limitPerMinute;
    }

    private static Map<String, String> bookPermit(String userId, Map<String, String> body) {
        Map<String, String> permit = new LinkedHashMap<>();
        permit.put("permit_id", "permit_" + (PERMITS.size() + 1));
        permit.put("user_id", userId);
        permit.put("ritual", body.get("ritual").toLowerCase(Locale.ROOT));
        permit.put("date", body.get("date"));
        permit.put("issued_at", DateTimeFormatter.ISO_INSTANT.format(Instant.now()));

        PERMITS.add(permit);
        return permit;
    }

    // Main "API" method
    public static ApiResponse handleNewPermitRequest(
            String token,
            Map<String, String> body,
            String clientIp,
            String userAgent) {
        ApiResponse resp = new ApiResponse();

        // 1) Auth
        AuthResult auth = verifyToken(token);
        if (!auth.ok) {
            logEvent("permit_request", null, "denied",
                    "auth_failed: " + auth.message + ", ip=" + clientIp);
            resp.status = "error";
            resp.message = "Authentication failed";
            return resp;
        }

        String userId = auth.userId;

        // 2) Rate limit
        boolean allowed = checkRateLimit(userId, 5);
        if (!allowed) {
            logEvent("permit_request", userId, "denied", "rate_limit_exceeded");
            resp.status = "error";
            resp.message = "Too many requests, please try again later";
            return resp;
        }

        // 3) Validate input
        ValidationResult val = validatePermitRequest(body);
        if (!val.ok) {
            logEvent("permit_request", userId, "denied",
                    "validation_error: " + val.message);
            resp.status = "error";
            resp.message = val.message;
            return resp;
        }

        // 4) Business logic with fail-safe error handling
        try {
            Map<String, String> permit = bookPermit(userId, body);
            logEvent("permit_request", userId, "success",
                    "permit_id=" + permit.get("permit_id"));
            resp.status = "success";
            resp.permit = permit;
            return resp;
        } catch (Exception ex) {
            logEvent("permit_request", userId, "error",
                    "internal_error_during_booking");
            resp.status = "error";
            resp.message = "Service unavailable, please try again later";
            return resp;
        }
    }

    // ---------- Demo main ----------

    public static void main(String[] args) {
        String token = "valid_token_1";

        Map<String, String> okRequest = new HashMap<>();
        okRequest.put("ritual", "tawaf");
        okRequest.put("date", "2025-06-10");

        ApiResponse r1 = handleNewPermitRequest(
                token,
                okRequest,
                "192.0.2.10",
                "demo-client/1.0");
        System.out.println("Valid request response:");
        System.out.println(r1);
        System.out.println();

        Map<String, String> badRitual = new HashMap<>();
        badRitual.put("ritual", "shopping");
        badRitual.put("date", "2025-06-10");

        ApiResponse r2 = handleNewPermitRequest(
                token,
                badRitual,
                "192.0.2.11",
                "demo-client/1.0");
        System.out.println("Invalid ritual response:");
        System.out.println(r2);
        System.out.println();

        REVOKED_TOKENS.add("valid_token_2");

        Map<String, String> anotherRequest = new HashMap<>();
        anotherRequest.put("ritual", "saee");
        anotherRequest.put("date", "2025-07-01");

        ApiResponse r3 = handleNewPermitRequest(
                "valid_token_2",
                anotherRequest,
                "192.0.2.12",
                "demo-client/1.0");
        System.out.println("Revoked token response:");
        System.out.println(r3);
    }
}
