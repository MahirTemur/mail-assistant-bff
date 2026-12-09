package com.mailassistant.bff.security;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Component;

/**
 * Exchange'in metadata belgesini (ör. https://mail.sirket.local/autodiscover/metadata/json/1)
 * indirir ve imzalama sertifikalarını bir saat önbellekte tutar. Yönlendirme izlenmez.
 */
@Component
public class HttpSigningKeyProvider implements SigningKeyProvider {

    private static final Duration TTL = Duration.ofHours(1);

    private record Cached(List<X509Certificate> certs, Instant fetchedAt) {}

    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();
    private final ObjectMapper mapper = new ObjectMapper();
    private final Map<URI, Cached> cache = new ConcurrentHashMap<>();

    @Override
    public List<X509Certificate> signingCertificates(URI metadataUrl, boolean forceRefresh) {
        Cached c = cache.get(metadataUrl);
        if (!forceRefresh && c != null && c.fetchedAt().plus(TTL).isAfter(Instant.now())) {
            return c.certs();
        }
        List<X509Certificate> certs = fetch(metadataUrl);
        cache.put(metadataUrl, new Cached(certs, Instant.now()));
        return certs;
    }

    private List<X509Certificate> fetch(URI url) {
        try {
            HttpRequest req = HttpRequest.newBuilder(url).timeout(Duration.ofSeconds(10)).GET().build();
            HttpResponse<String> res = http.send(req, HttpResponse.BodyHandlers.ofString());
            if (res.statusCode() != 200) {
                throw new InvalidTokenException("Exchange metadata alınamadı: HTTP " + res.statusCode());
            }
            return parse(res.body());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new InvalidTokenException("Exchange metadata alınamadı", e);
        } catch (InvalidTokenException e) {
            throw e;
        } catch (Exception e) {
            throw new InvalidTokenException("Exchange metadata alınamadı", e);
        }
    }

    List<X509Certificate> parse(String json) throws Exception {
        List<X509Certificate> out = new ArrayList<>();
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        for (JsonNode key : mapper.readTree(json).path("keys")) {
            String value = key.path("keyvalue").path("value").asText("");
            if (value.isBlank()) continue;
            byte[] der = Base64.getMimeDecoder().decode(value);
            out.add((X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der)));
        }
        return out;
    }
}
