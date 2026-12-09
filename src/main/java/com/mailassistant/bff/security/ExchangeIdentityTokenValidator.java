package com.mailassistant.bff.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.mailassistant.bff.config.AppProperties;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/**
 * Exchange on-prem "user identity token" doğrulaması.
 *
 * <ol>
 *   <li>Token RS256 ile imzalı olmalı ve appctx.version "ExIdTok.V1" olmalı.</li>
 *   <li>appctx.amurl yalnızca izinli Exchange host'larını gösterebilir (sahte sunucu engeli).</li>
 *   <li>İmza, o adresteki metadata belgesinden alınan sertifikayla doğrulanır (x5t eşleşmesi).</li>
 *   <li>exp/nbf, aud (add-in URL'i) ve iss (Exchange uygulama kimliği) kontrol edilir.</li>
 * </ol>
 */
@Component
@Profile("!dev")
public class ExchangeIdentityTokenValidator implements IdentityTokenValidator {

    static final String EXCHANGE_APP_ID = "00000002-0000-0ff1-ce00-000000000000";
    static final String TOKEN_VERSION = "ExIdTok.V1";
    private static final int MAX_TOKEN_LENGTH = 8192;

    private final AppProperties.Exchange cfg;
    private final SigningKeyProvider keys;
    private final Clock clock;
    private final ObjectMapper mapper = new ObjectMapper();

    @Autowired
    public ExchangeIdentityTokenValidator(AppProperties props, SigningKeyProvider keys) {
        this(props.exchange(), keys, Clock.systemUTC());
    }

    ExchangeIdentityTokenValidator(AppProperties.Exchange cfg, SigningKeyProvider keys, Clock clock) {
        this.cfg = cfg;
        this.keys = keys;
        this.clock = clock;
    }

    @Override
    public ExchangeIdentity validate(String token) {
        if (token == null || token.isBlank()) {
            throw new InvalidTokenException("Exchange kimlik token'ı gönderilmedi");
        }
        if (token.length() > MAX_TOKEN_LENGTH) {
            throw new InvalidTokenException("Token beklenenden uzun");
        }
        try {
            SignedJWT jwt = SignedJWT.parse(token);
            if (!JWSAlgorithm.RS256.equals(jwt.getHeader().getAlgorithm())) {
                throw new InvalidTokenException("Desteklenmeyen imza algoritması");
            }
            JWTClaimsSet claims = jwt.getJWTClaimsSet();
            Map<String, Object> appctx = readAppCtx(claims.getClaim("appctx"));

            if (!TOKEN_VERSION.equals(appctx.get("version"))) {
                throw new InvalidTokenException("Token sürümü tanınmıyor");
            }
            URI amurl = allowedMetadataUrl(String.valueOf(appctx.get("amurl")));

            X509Certificate cert = findCertificate(amurl, jwt);
            cert.checkValidity(java.util.Date.from(clock.instant()));
            if (!jwt.verify(new RSASSAVerifier((RSAPublicKey) cert.getPublicKey()))) {
                throw new InvalidTokenException("Token imzası geçersiz");
            }

            Instant now = clock.instant();
            Instant exp = toInstant(claims.getExpirationTime(), "exp");
            Instant nbf = toInstant(claims.getNotBeforeTime(), "nbf");
            if (now.isAfter(exp.plusSeconds(cfg.clockSkewSeconds()))) {
                throw new InvalidTokenException("Token süresi dolmuş");
            }
            if (now.isBefore(nbf.minusSeconds(cfg.clockSkewSeconds()))) {
                throw new InvalidTokenException("Token henüz geçerli değil");
            }

            if (!audienceAllowed(claims.getAudience())) {
                throw new InvalidTokenException("Token bu add-in için üretilmemiş (aud)");
            }
            String iss = claims.getIssuer();
            if (iss == null || !iss.toLowerCase(Locale.ROOT).startsWith(EXCHANGE_APP_ID + "@")) {
                throw new InvalidTokenException("Token Exchange tarafından üretilmemiş (iss)");
            }
            String uid = String.valueOf(appctx.getOrDefault("msexchuid", ""));
            if (uid.isBlank()) {
                throw new InvalidTokenException("Token'da kullanıcı kimliği (msexchuid) yok");
            }
            return new ExchangeIdentity(uid, amurl.toString(), iss, nbf, exp, sha256(token));
        } catch (InvalidTokenException e) {
            throw e;
        } catch (Exception e) {
            throw new InvalidTokenException("Token doğrulanamadı", e);
        }
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> readAppCtx(Object raw) throws Exception {
        // Exchange appctx'i çoğunlukla JSON metni olarak gömer; nesne geldiği de olur.
        if (raw instanceof Map<?, ?> m) return (Map<String, Object>) m;
        if (raw instanceof String s) return mapper.readValue(s, Map.class);
        throw new InvalidTokenException("Token'da appctx alanı yok");
    }

    private URI allowedMetadataUrl(String amurl) {
        URI uri;
        try {
            uri = URI.create(amurl);
        } catch (IllegalArgumentException e) {
            throw new InvalidTokenException("amurl geçersiz");
        }
        String host = uri.getHost();
        boolean allowed = "https".equalsIgnoreCase(uri.getScheme())
                && host != null
                && cfg.allowedMetadataHosts().stream().anyMatch(h -> h.trim().equalsIgnoreCase(host));
        if (!allowed) {
            throw new InvalidTokenException("Token izinli olmayan bir Exchange sunucusunu gösteriyor");
        }
        return uri;
    }

    @SuppressWarnings("deprecation") // Exchange yalnızca SHA-1 parmak izi (x5t) gönderir
    private X509Certificate findCertificate(URI amurl, SignedJWT jwt) throws Exception {
        Base64URL x5t = jwt.getHeader().getX509CertThumbprint();
        if (x5t == null) throw new InvalidTokenException("Token başlığında x5t yok");
        byte[] wanted = x5t.decode();
        Optional<X509Certificate> cert = match(keys.signingCertificates(amurl, false), wanted);
        if (cert.isEmpty()) {
            // Sertifika yenilenmiş olabilir: önbelleği bir kez tazele.
            cert = match(keys.signingCertificates(amurl, true), wanted);
        }
        return cert.orElseThrow(() -> new InvalidTokenException("İmzalama sertifikası bulunamadı"));
    }

    private Optional<X509Certificate> match(List<X509Certificate> certs, byte[] sha1) throws Exception {
        for (X509Certificate c : certs) {
            byte[] thumb = MessageDigest.getInstance("SHA-1").digest(c.getEncoded());
            if (MessageDigest.isEqual(thumb, sha1)) return Optional.of(c);
        }
        return Optional.empty();
    }

    private boolean audienceAllowed(List<String> audiences) {
        if (audiences == null) return false;
        return audiences.stream()
                .map(a -> a.toLowerCase(Locale.ROOT))
                .anyMatch(a -> cfg.allowedAudiencePrefixes().stream()
                        .map(p -> p.trim().toLowerCase(Locale.ROOT))
                        .anyMatch(p -> !p.isEmpty() && a.startsWith(p)));
    }

    private static Instant toInstant(java.util.Date d, String name) {
        if (d == null) throw new InvalidTokenException("Token'da " + name + " alanı yok");
        return d.toInstant();
    }

    static String sha256(String token) throws Exception {
        return HexFormat.of()
                .formatHex(MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8)));
    }
}
