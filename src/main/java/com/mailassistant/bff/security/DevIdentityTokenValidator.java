package com.mailassistant.bff.security;

import java.time.Instant;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/** Yalnızca "dev" profili: Exchange olmadan yerel geliştirme için her token'ı kabul eder. */
@Component
@Profile("dev")
public class DevIdentityTokenValidator implements IdentityTokenValidator {
    @Override
    public ExchangeIdentity validate(String token) {
        if (token == null || token.isBlank()) {
            throw new InvalidTokenException("Exchange kimlik token'ı gönderilmedi");
        }
        Instant now = Instant.now();
        return new ExchangeIdentity("dev-msexchuid", "dev", "dev", now, now.plusSeconds(3600), "dev");
    }
}
