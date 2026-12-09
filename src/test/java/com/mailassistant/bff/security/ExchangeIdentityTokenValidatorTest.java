package com.mailassistant.bff.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mailassistant.bff.config.AppProperties;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.List;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class ExchangeIdentityTokenValidatorTest {

    static final Instant NOW = Instant.parse("2026-12-09T09:00:00Z");
    static final String AMURL = "https://mail.sirket.local:443/autodiscover/metadata/json/1";
    static final String AUD = "https://mail-assistant.sirket.local/index.html";
    static final String ISS = "00000002-0000-0ff1-ce00-000000000000@sirket.local";

    static KeyPair exchangeKey;
    static X509Certificate exchangeCert;
    static KeyPair attackerKey;

    @BeforeAll
    static void keys() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        exchangeKey = gen.generateKeyPair();
        attackerKey = gen.generateKeyPair();
        X500Principal name = new X500Principal("CN=Exchange Test");
        exchangeCert = new JcaX509CertificateConverter()
                .getCertificate(new JcaX509v3CertificateBuilder(
                                name,
                                BigInteger.ONE,
                                Date.from(NOW.minusSeconds(86400)),
                                Date.from(NOW.plusSeconds(86400)),
                                name,
                                exchangeKey.getPublic())
                        .build(new JcaContentSignerBuilder("SHA256withRSA").build(exchangeKey.getPrivate())));
    }

    ExchangeIdentityTokenValidator validator() {
        var cfg = new AppProperties.Exchange(
                List.of("mail.sirket.local"), List.of("https://mail-assistant.sirket.local/"), 300);
        SigningKeyProvider keys = (url, refresh) -> List.of(exchangeCert);
        return new ExchangeIdentityTokenValidator(cfg, keys, Clock.fixed(NOW, ZoneOffset.UTC));
    }

    String token(KeyPair signer, String amurl, String aud, Instant exp) throws Exception {
        byte[] thumb = MessageDigest.getInstance("SHA-1").digest(exchangeCert.getEncoded());
        @SuppressWarnings("deprecation")
        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                .x509CertThumbprint(Base64URL.encode(thumb))
                .build();
        String appctx = "{\"msexchuid\":\"53e925fa-76ba-45e1-be0f-4ef08b59d389@sirket.local\","
                + "\"version\":\"ExIdTok.V1\",\"amurl\":\"" + amurl + "\"}";
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .audience(aud)
                .issuer(ISS)
                .notBeforeTime(Date.from(NOW.minusSeconds(60)))
                .expirationTime(Date.from(exp))
                .claim("appctx", appctx)
                .build();
        SignedJWT jwt = new SignedJWT(header, claims);
        jwt.sign(new RSASSASigner(signer.getPrivate()));
        return jwt.serialize();
    }

    @Test
    void acceptsValidToken() throws Exception {
        ExchangeIdentity id = validator().validate(token(exchangeKey, AMURL, AUD, NOW.plusSeconds(3600)));
        assertThat(id.msexchuid()).isEqualTo("53e925fa-76ba-45e1-be0f-4ef08b59d389@sirket.local");
        assertThat(id.amurl()).isEqualTo(AMURL);
        assertThat(id.tokenSha256()).hasSize(64);
    }

    @Test
    void rejectsTokenSignedByAnotherKey() throws Exception {
        String forged = token(attackerKey, AMURL, AUD, NOW.plusSeconds(3600));
        assertThatThrownBy(() -> validator().validate(forged))
                .isInstanceOf(InvalidTokenException.class)
                .hasMessageContaining("imza");
    }

    @Test
    void rejectsMetadataUrlOutsideAllowList() throws Exception {
        String t = token(exchangeKey, "https://evil.example.com/metadata/json/1", AUD, NOW.plusSeconds(3600));
        assertThatThrownBy(() -> validator().validate(t))
                .isInstanceOf(InvalidTokenException.class)
                .hasMessageContaining("izinli olmayan");
    }

    @Test
    void rejectsPlainHttpMetadataUrl() throws Exception {
        String t = token(exchangeKey, "http://mail.sirket.local/autodiscover/metadata/json/1", AUD, NOW.plusSeconds(60));
        assertThatThrownBy(() -> validator().validate(t)).isInstanceOf(InvalidTokenException.class);
    }

    @Test
    void rejectsExpiredToken() throws Exception {
        String t = token(exchangeKey, AMURL, AUD, NOW.minusSeconds(3600));
        assertThatThrownBy(() -> validator().validate(t))
                .isInstanceOf(InvalidTokenException.class)
                .hasMessageContaining("süresi");
    }

    @Test
    void rejectsTokenIssuedForAnotherAddin() throws Exception {
        String t = token(exchangeKey, AMURL, "https://baska-eklenti.sirket.local/index.html", NOW.plusSeconds(3600));
        assertThatThrownBy(() -> validator().validate(t))
                .isInstanceOf(InvalidTokenException.class)
                .hasMessageContaining("aud");
    }

    @Test
    void rejectsMissingOrGarbageToken() {
        assertThatThrownBy(() -> validator().validate(null)).isInstanceOf(InvalidTokenException.class);
        assertThatThrownBy(() -> validator().validate("abc.def.ghi")).isInstanceOf(InvalidTokenException.class);
    }
}
