package com.mailassistant.bff.web;

import com.mailassistant.bff.audit.AuditService;
import com.mailassistant.bff.config.CorsConfig;
import com.mailassistant.bff.directory.DirectoryService;
import com.mailassistant.bff.directory.DirectoryUser;
import com.mailassistant.bff.security.ExchangeIdentity;
import com.mailassistant.bff.security.ForbiddenException;
import com.mailassistant.bff.security.IdentityTokenValidator;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Locale;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;

/** Her istekte yetki kontrollerini sırayla uygular; biri bile tutmazsa istek backend'e gitmez. */
@Component
public class UserContextResolver {
    private final IdentityTokenValidator tokens;
    private final DirectoryService directory;
    private final AuditService audit;

    public UserContextResolver(IdentityTokenValidator tokens, DirectoryService directory, AuditService audit) {
        this.tokens = tokens;
        this.directory = directory;
        this.audit = audit;
    }

    public UserContext resolve(HttpServletRequest request) {
        // 1) Windows kimliği (Kerberos) güvenlik filtresinde doğrulandı.
        String username = currentUsername();
        // 2) Outlook, Exchange'de oturum açmış mı? İmzalı token ile kanıtlanır.
        ExchangeIdentity exchange = tokens.validate(request.getHeader(CorsConfig.TOKEN_HEADER));
        // 3) Kullanıcı AD'de var mı, gerekli gruba üye mi? Mail ve sicil buradan gelir.
        DirectoryUser user = directory
                .find(username)
                .orElseThrow(() -> new ForbiddenException("Kullanıcı dizinde bulunamadı"));
        if (!user.authorized()) {
            throw new ForbiddenException("Bu eklentiyi kullanma yetkiniz yok");
        }
        // 4) Posta kutusu bu Windows kullanıcısına mı ait?
        audit.checkBinding(exchange, username);
        return new UserContext(username, user, exchange);
    }

    public static String currentUsername() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        return auth == null ? "" : normalize(auth.getName());
    }

    /** "kullanici@REALM" ve "DOMAIN\kullanici" biçimlerini sAMAccountName'e indirger. */
    static String normalize(String principal) {
        String name = principal == null ? "" : principal;
        int at = name.indexOf('@');
        if (at > 0) name = name.substring(0, at);
        int slash = name.lastIndexOf('\\');
        if (slash >= 0) name = name.substring(slash + 1);
        return name.toLowerCase(Locale.ROOT);
    }
}
