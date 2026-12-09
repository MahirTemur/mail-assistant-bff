package com.mailassistant.bff.security;

public interface IdentityTokenValidator {
    /** Token geçerliyse kimliği döner, değilse {@link InvalidTokenException} fırlatır. */
    ExchangeIdentity validate(String token);
}
