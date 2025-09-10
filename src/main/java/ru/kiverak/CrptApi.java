package ru.kiverak;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonValue;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.FileInputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Base64;
import java.util.Deque;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantLock;
import java.util.regex.Pattern;

public class CrptApi {
    private static final String BASE_API_URI = "https://ismp.crpt.ru";
    private static final String CREATE_PRODUCT_URI = "/api/v3/lk/documents/create";
    public static final String AUTH_CERT_KEY_URI = "https://ismp.crpt.ru/api/v3/auth/cert/key";
    public static final String AUTH_CERT_URI = "https://ismp.crpt.ru/api/v3/auth/cert/";
    private static final Pattern BASE64_PATTERN = Pattern.compile("^[A-Za-z0-9+/=]+$");
    public static final String SSL_PASSWORD = "password";

    private static final Logger log = LoggerFactory.getLogger(CrptApi.class);

    private final TimeUnit timeUnit;
    private final int requestLimit;
    private final long timeWindowMillis;
    private final Deque<Long> requestTimestamps = new ArrayDeque<>();
    private final Lock lock = new ReentrantLock(true);
    private final Condition notExceeded = lock.newCondition();
    private final ObjectMapper objectMapper = new ObjectMapper();

    public CrptApi(TimeUnit timeUnit, int requestLimit) {
        this.timeUnit = Objects.requireNonNull(timeUnit);
        if (requestLimit <= 0) throw new IllegalArgumentException("Request limit must be positive");
        this.requestLimit = requestLimit;
        this.timeWindowMillis = timeUnit.toMillis(1);
    }

    public void createDocument(final Document document) throws Exception {
        waitForPermit();

        if (!isValidBase64(document.getProductDocument())) {
            throw new IllegalArgumentException("product_document не является допустимым Base64");
        }
        if (!isValidBase64(document.getSignature())) {
            throw new IllegalArgumentException("signature не является допустимым Base64");
        }

        final String uri;
        if (document.getProductGroup() != null && !document.getProductGroup().isBlank()) {
            uri = String.join("", BASE_API_URI, CREATE_PRODUCT_URI, "?pg=", document.getProductGroup());
        } else {
            uri = String.join("", BASE_API_URI, CREATE_PRODUCT_URI, "?pg=", "");
        }

        String token;
        try {
            token = this.getToken();
        } catch (Exception e) {
            throw new RuntimeException("Error getting token: " + e.getMessage());
        }

        String body = objectMapper.writeValueAsString(document);
        HttpRequest request = HttpRequest.newBuilder()
                .uri(new URI(uri))
                .POST(BodyPublishers.ofString(body))
                .header("Content-Type", "application/json")
                .header("Authorization", "Bearer " + token)
                .build();

        HttpClient httpClient = this.createHttpClient();

        HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
        log.info("Response status code: {} for document: {}", response.statusCode(), document);

        if (response.statusCode() != 200) {
            throw new RuntimeException("API responded with status " + response.statusCode() + ": " + response.body());
        }
    }

    private void waitForPermit() throws InterruptedException {
        lock.lock();
        try {
            long now = System.currentTimeMillis();

            while (true) {
                if (requestTimestamps.size() < requestLimit) {
                    requestTimestamps.addLast(now);
                    return;
                }

                long earliest = requestTimestamps.peekFirst();
                long timeSinceFirst = now - earliest;

                if (timeSinceFirst >= timeWindowMillis) {
                    requestTimestamps.removeFirst();
                    requestTimestamps.addLast(now);
                    return;
                } else {
                    long waitTime = timeWindowMillis - timeSinceFirst;
                    notExceeded.await(waitTime, TimeUnit.MILLISECONDS);
                    now = System.currentTimeMillis();
                }
            }
        } finally {
            lock.unlock();
        }
    }

    private HttpClient createHttpClient() {
        return HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .build();
    }

    private boolean isValidBase64(String base64) {
        return base64 != null && BASE64_PATTERN.matcher(base64).matches();
    }

    public String getToken() throws Exception {
        CertRequest certRequest = this.getCertRequest();

        PrivateKey privateKey = new KeyLoader().loadPrivateKey("cert.pfx", SSL_PASSWORD);
        String signedBase64 = new CryptoUtils().sign(certRequest.getData(), privateKey);

        return this.getAuthToken(certRequest.getUuid(), signedBase64);
    }

    public CertRequest getCertRequest() throws Exception {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(AUTH_CERT_KEY_URI))
                .GET()
                .header("Accept", "application/json")
                .build();

        HttpClient httpClient = createHttpClient();

        HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != 200) {
            throw new RuntimeException("Authorization failed: " + response.body());
        }

        log.info("Auth response: {}", response.body());
        return objectMapper.readValue(response.body(), CertRequest.class);
    }

    public String getAuthToken(String uuid, String signedDataBase64) throws Exception {
        String json = String.format("{\"uuid\":\"%s\",\"data\":\"%s\"}", uuid, signedDataBase64);

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(AUTH_CERT_URI))
                .header("Content-Type", "application/json;charset=UTF-8")
                .POST(HttpRequest.BodyPublishers.ofString(json))
                .build();

        HttpClient httpClient = createHttpClient();

        HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != 200) {
            throw new RuntimeException("Couldn't get auth token: " + response.body());
        }

        return objectMapper.readValue(response.body(), TokenResponse.class).getToken();
    }

    public static class KeyLoader {
        public PrivateKey loadPrivateKey(String keystorePath, String password) throws Exception {
            KeyStore keyStore = KeyStore.getInstance("PKCS12");
            keyStore.load(new FileInputStream(keystorePath), password.toCharArray());

            String alias = keyStore.aliases().nextElement();
            return (PrivateKey) keyStore.getKey(alias, password.toCharArray());
        }
    }

    public static class CryptoUtils {
        public String sign(String data, PrivateKey privateKey) throws Exception {
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initSign(privateKey);
            signature.update(data.getBytes(StandardCharsets.UTF_8));
            byte[] signedBytes = signature.sign();
            return Base64.getEncoder().encodeToString(signedBytes);
        }
    }

    public static class Document {

        @JsonProperty("document_format")
        private DocumentFormat documentFormat;

        @JsonProperty("product_document")
        private String productDocument;

        @JsonProperty("product_group")
        private String productGroup;

        @JsonProperty("signature")
        private String signature;

        @JsonProperty("type")
        private DocumentType type;

        public Document() {
        }

        public Document(DocumentFormat documentFormat, String productDocument, String productGroup, String signature, DocumentType type) {
            this.documentFormat = documentFormat;
            this.productDocument = productDocument;
            this.productGroup = productGroup;
            this.signature = signature;
            this.type = type;
        }

        public DocumentFormat getDocumentFormat() {
            return documentFormat;
        }

        public void setDocumentFormat(DocumentFormat documentFormat) {
            this.documentFormat = documentFormat;
        }

        public String getProductDocument() {
            return productDocument;
        }

        public void setProductDocument(String productDocument) {
            this.productDocument = productDocument;
        }

        public String getProductGroup() {
            return productGroup;
        }

        public void setProductGroup(String productGroup) {
            this.productGroup = productGroup;
        }

        public String getSignature() {
            return signature;
        }

        public void setSignature(String signature) {
            this.signature = signature;
        }

        public DocumentType getType() {
            return type;
        }

        public void setType(DocumentType type) {
            this.type = type;
        }

        @Override
        public String toString() {
            return "Document{" +
                    "documentFormat=" + documentFormat +
                    ", productDocument='" + productDocument + '\'' +
                    ", productGroup='" + productGroup + '\'' +
                    ", signature='" + signature + '\'' +
                    ", type=" + type +
                    '}';
        }
    }

    public enum DocumentFormat {
        MANUAL,
        XML,
        CSV;

        @JsonCreator
        public static DocumentFormat fromString(String value) {
            return DocumentFormat.valueOf(value.toUpperCase());
        }

        @JsonValue
        public String toValue() {
            return name();
        }

    }

    public enum DocumentType {
        LP_INTRODUCE_GOODS,
        AGGREGATION_DOCUMENT;

        @JsonCreator
        public static DocumentType fromString(String value) {
            return DocumentType.valueOf(value.toUpperCase());
        }

        @JsonValue
        public String toValue() {
            return name();
        }

    }

    public static class CertRequest {
        private String uuid;

        private String data;

        public CertRequest() {
        }

        public CertRequest(String data, String uuid) {
            this.data = data;
            this.uuid = uuid;
        }

        public String getUuid() {
            return uuid;
        }

        public void setUuid(String uuid) {
            this.uuid = uuid;
        }

        public String getData() {
            return data;
        }

        public void setData(String data) {
            this.data = data;
        }

    }

    public static class TokenResponse {
        private String token;

        public TokenResponse() {
        }

        public TokenResponse(String token) {
            this.token = token;
        }

        public String getToken() {
            return token;
        }

        public void setToken(String token) {
            this.token = token;
        }
    }
}
