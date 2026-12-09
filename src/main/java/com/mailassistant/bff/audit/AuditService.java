package com.mailassistant.bff.audit;

import com.mailassistant.bff.security.ExchangeIdentity;
import com.mailassistant.bff.security.ForbiddenException;
import com.mailassistant.bff.web.UserContext;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;

@Service
public class AuditService {
    private final AuditRepository audits;
    private final IdentityBindingRepository bindings;

    public AuditService(AuditRepository audits, IdentityBindingRepository bindings) {
        this.audits = audits;
        this.bindings = bindings;
    }

    /**
     * Exchange token'ı mail adresi taşımadığı için posta kutusu kimliği ilk kullanımda Windows
     * kullanıcısına bağlanır. Aynı posta kutusu sonradan başka bir Windows kullanıcısıyla
     * gelirse istek reddedilir (başkasının token'ını kullanma girişimi).
     */
    public void checkBinding(ExchangeIdentity exchange, String username) {
        IdentityBinding binding = bindings.findById(exchange.msexchuid()).orElseGet(() -> {
            try {
                return bindings.saveAndFlush(new IdentityBinding(exchange.msexchuid(), username));
            } catch (DataIntegrityViolationException e) {
                // Aynı anda gelen ilk iki istek: kaydı diğeri oluşturdu.
                return bindings.findById(exchange.msexchuid()).orElseThrow();
            }
        });
        if (!binding.getUsername().equalsIgnoreCase(username)) {
            throw new ForbiddenException("Outlook oturumu ile Windows kullanıcısı eşleşmiyor");
        }
    }

    public void allowed(String action, UserContext user, String itemId, String remoteAddress) {
        AuditRecord r = new AuditRecord(action, "ALLOWED");
        r.setUsername(user.username());
        r.setEmail(user.directory().email());
        r.setSicil(user.directory().sicil());
        r.setMsexchuid(user.exchange().msexchuid());
        r.setMetadataUrl(user.exchange().amurl());
        r.setTokenSha256(user.exchange().tokenSha256());
        r.setTokenNotBefore(user.exchange().notBefore());
        r.setTokenExpiresAt(user.exchange().expiresAt());
        r.setItemId(itemId);
        r.setRemoteAddress(remoteAddress);
        audits.save(r);
    }

    public void denied(String action, String username, String reason, String remoteAddress) {
        AuditRecord r = new AuditRecord(action, "DENIED");
        r.setUsername(username);
        r.setDetail(reason == null ? null : reason.substring(0, Math.min(500, reason.length())));
        r.setRemoteAddress(remoteAddress);
        audits.save(r);
    }
}
