import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

/**
 * A small web server for the PRESENT cipher frontend.
 *
 * It uses only the JDK, so there is nothing extra to install.
 * It calls the same encrypt and decrypt methods as the command
 * line menu in PresentCipher.java. The cipher itself is not
 * changed here.
 *
 * Run it from the project folder:
 *   javac -d out src/PresentCipher.java src/PresentCipherServer.java
 *   java -cp out PresentCipherServer
 * Then open http://localhost:8080 in your browser.
 */
public class PresentCipherServer {

    private static final int MAX_UPLOAD_BYTES = 20 * 1024 * 1024;

    public static void main(String[] args) throws IOException {
        int port = 8080;
        String envPort = System.getenv("PORT");
        if (envPort != null && !envPort.isEmpty()) {
            port = Integer.parseInt(envPort);
        }

        HttpServer server = HttpServer.create(new InetSocketAddress(port), 0);
        server.createContext("/", PresentCipherServer::handleRoot);
        server.createContext("/api/health", PresentCipherServer::handleHealth);
        server.createContext("/api/process", PresentCipherServer::handleProcess);
        server.setExecutor(null);
        server.start();

        System.out.println("PRESENT Cipher frontend running on http://localhost:" + port);
        System.out.println("Open that address in your browser. Press Ctrl+C to stop.");
    }

    private static void handleRoot(HttpExchange exchange) throws IOException {
        if (!"GET".equals(exchange.getRequestMethod())) {
            sendError(exchange, 405, "Use GET for this page.");
            return;
        }
        String path = exchange.getRequestURI().getPath();
        if (!"/".equals(path) && !"/index.html".equals(path)) {
            sendError(exchange, 404, "Page not found.");
            return;
        }
        Path page = findFrontend();
        if (page == null) {
            sendError(exchange, 500,
                    "Could not find frontend/index.html. Run the server from the project folder.");
            return;
        }
        byte[] body = Files.readAllBytes(page);
        exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
        sendBytes(exchange, 200, body);
    }

    private static Path findFrontend() {
        String[] candidates = {
                "frontend/index.html",
                "../frontend/index.html",
                "src/../frontend/index.html"
        };
        for (String candidate : candidates) {
            Path path = Paths.get(candidate);
            if (Files.exists(path)) {
                return path;
            }
        }
        return null;
    }

    private static void handleHealth(HttpExchange exchange) throws IOException {
        byte[] body = "{\"status\":\"ok\"}".getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        sendBytes(exchange, 200, body);
    }

    private static void handleProcess(HttpExchange exchange) throws IOException {
        if (!"POST".equals(exchange.getRequestMethod())) {
            sendError(exchange, 405, "Use POST to encrypt or decrypt.");
            return;
        }

        Map<String, String> query = parseQuery(exchange.getRequestURI().getRawQuery());
        String mode = query.getOrDefault("mode", "");
        String type = query.getOrDefault("type", "");

        if (!"encrypt".equals(mode) && !"decrypt".equals(mode)) {
            sendError(exchange, 400, "Choose encrypt or decrypt.");
            return;
        }
        if (!"text".equals(type) && !"image".equals(type) && !"voice".equals(type)) {
            sendError(exchange, 400, "Choose text, image or voice.");
            return;
        }

        byte[] input = exchange.getRequestBody().readAllBytes();
        if (input.length == 0) {
            sendError(exchange, 400, "Nothing was uploaded. Choose a file or write some text first.");
            return;
        }
        if (input.length > MAX_UPLOAD_BYTES) {
            sendError(exchange, 413, "That file is too big. The limit here is 20 MB.");
            return;
        }

        try {
            byte[] result;
            String contentType;
            String fileName;

            if ("text".equals(type)) {
                contentType = "text/plain; charset=utf-8";
                if ("encrypt".equals(mode)) {
                    byte[] encrypted = PresentCipher.encrypt(input);
                    result = Base64.getEncoder().encodeToString(encrypted)
                            .getBytes(StandardCharsets.UTF_8);
                    fileName = "encrypted_text.txt";
                } else {
                    String cleaned = new String(input, StandardCharsets.UTF_8).trim();
                    byte[] encrypted;
                    try {
                        encrypted = Base64.getDecoder().decode(cleaned);
                    } catch (IllegalArgumentException e) {
                        sendError(exchange, 400,
                                "That is not valid encrypted text. Paste the Base64 text from encryption.");
                        return;
                    }
                    if (!looksLikeEncryptedBlocks(encrypted)) {
                        sendError(exchange, 400,
                                "That encrypted text looks damaged, so it cannot be decrypted.");
                        return;
                    }
                    result = PresentCipher.decrypt(encrypted);
                    fileName = "decrypted_text.txt";
                }
            } else if ("image".equals(type)) {
                if (!PresentCipher.isPng(input)) {
                    sendError(exchange, 400, "That file is not a PNG image. Choose a .png file.");
                    return;
                }
                result = "encrypt".equals(mode)
                        ? PresentCipher.encryptImage(input)
                        : PresentCipher.decryptImage(input);
                contentType = "image/png";
                fileName = ("encrypt".equals(mode) ? "encrypted_" : "decrypted_") + "image.png";
            } else {
                if ("encrypt".equals(mode)) {
                    if (!PresentCipher.isOgg(input)) {
                        sendError(exchange, 400, "That file is not an OGG voice file. Choose a .ogg file.");
                        return;
                    }
                    result = PresentCipher.encryptVoice(input);
                    fileName = "encrypted_voice.ogg";
                } else {
                    if (input.length <= 27 || (input.length - 27) % 8 != 0) {
                        sendError(exchange, 400,
                                "That encrypted voice file looks damaged, so it cannot be decrypted.");
                        return;
                    }
                    result = PresentCipher.decryptVoice(input);
                    if (!PresentCipher.isOgg(result)) {
                        sendError(exchange, 400,
                                "Decryption did not produce a valid OGG voice file.");
                        return;
                    }
                    fileName = "decrypted_voice.ogg";
                }
                contentType = "audio/ogg";
            }

            exchange.getResponseHeaders().set("Content-Type", contentType);
            exchange.getResponseHeaders().set("Content-Disposition",
                    "attachment; filename=\"" + fileName + "\"");
            sendBytes(exchange, 200, result);
        } catch (Exception e) {
            sendError(exchange, 400,
                    "Could not " + mode + " that " + type + ". Check the file and try again.");
        }
    }

    /**
     * Encrypted text from this program is always a whole number of
     * 8-byte blocks, and the last byte says how much padding was
     * added. Checking that first gives a clear error instead of
     * a crash on damaged input.
     */
    private static boolean looksLikeEncryptedBlocks(byte[] data) {
        if (data.length == 0 || data.length % 8 != 0) {
            return false;
        }
        int padding = (data[data.length - 1] ^ 0xAA) & 0xFF;
        return padding >= 1 && padding <= 8 && padding <= data.length;
    }

    private static Map<String, String> parseQuery(String rawQuery) {
        Map<String, String> query = new HashMap<>();
        if (rawQuery == null || rawQuery.isEmpty()) {
            return query;
        }
        for (String pair : rawQuery.split("&")) {
            String[] parts = pair.split("=", 2);
            if (parts.length == 2) {
                query.put(parts[0], parts[1]);
            }
        }
        return query;
    }

    private static void sendError(HttpExchange exchange, int status, String message)
            throws IOException {
        String safe = message.replace("\\", "\\\\").replace("\"", "\\\"");
        byte[] body = ("{\"error\":\"" + safe + "\"}").getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        sendBytes(exchange, status, body);
    }

    private static void sendBytes(HttpExchange exchange, int status, byte[] body)
            throws IOException {
        exchange.sendResponseHeaders(status, body.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(body);
        }
    }
}
