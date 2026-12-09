package com.mailassistant.bff.security;

import java.time.Instant;

/** Doğrulanmış Exchange identity token'ından çıkan bilgiler. */
public record ExchangeIdentity(
        String msexchuid, String amurl, String issuer, Instant notBefore, Instant expiresAt, String tokenSha256) {}
