package com.mailassistant.bff.directory;

import static org.springframework.ldap.query.LdapQueryBuilder.query;

import com.mailassistant.bff.config.AppProperties;
import java.util.List;
import java.util.Optional;
import javax.naming.NamingEnumeration;
import javax.naming.directory.Attribute;
import javax.naming.directory.Attributes;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.ldap.core.AttributesMapper;
import org.springframework.ldap.core.LdapTemplate;
import org.springframework.ldap.core.support.LdapContextSource;
import org.springframework.stereotype.Service;

/** Kullanıcının mail adresini, sicilini ve (istenirse) grup üyeliğini Active Directory'den okur. */
@Service
@ConditionalOnProperty(name = "app.wia.enabled", havingValue = "true")
public class LdapDirectoryService implements DirectoryService {

    private final LdapTemplate ldap;
    private final AppProperties.Ad cfg;

    public LdapDirectoryService(AppProperties props) {
        this.cfg = props.ad();
        LdapContextSource source = new LdapContextSource();
        source.setUrl(cfg.url());
        source.setBase(cfg.base());
        source.setUserDn(cfg.userDn());
        source.setPassword(cfg.password());
        source.setReferral("follow");
        source.afterPropertiesSet();
        this.ldap = new LdapTemplate(source);
        this.ldap.setIgnorePartialResultException(true);
    }

    @Override
    public Optional<DirectoryUser> find(String samAccountName) {
        AttributesMapper<DirectoryUser> mapper = attrs -> new DirectoryUser(
                samAccountName,
                text(attrs, "mail"),
                text(attrs, cfg.sicilAttribute()),
                text(attrs, "displayName"),
                isAuthorized(attrs));
        // LdapQueryBuilder değeri kaçışlar; LDAP injection'a karşı elle filtre kurulmaz.
        List<DirectoryUser> found = ldap.search(
                query().attributes("mail", "displayName", cfg.sicilAttribute(), "memberOf")
                        .where("objectClass")
                        .is("user")
                        .and("sAMAccountName")
                        .is(samAccountName),
                mapper);
        return found.size() == 1 ? Optional.of(found.get(0)) : Optional.empty();
    }

    /** Not: yalnızca doğrudan üyelik kontrol edilir; iç içe gruplar çözülmez. */
    private boolean isAuthorized(Attributes attrs) throws javax.naming.NamingException {
        String required = cfg.requiredGroupDn();
        if (required == null || required.isBlank()) return true;
        Attribute memberOf = attrs.get("memberOf");
        if (memberOf == null) return false;
        NamingEnumeration<?> all = memberOf.getAll();
        while (all.hasMore()) {
            if (required.equalsIgnoreCase(String.valueOf(all.next()))) return true;
        }
        return false;
    }

    private static String text(Attributes attrs, String name) throws javax.naming.NamingException {
        Attribute a = attrs.get(name);
        return a == null || a.get() == null ? "" : a.get().toString();
    }
}
