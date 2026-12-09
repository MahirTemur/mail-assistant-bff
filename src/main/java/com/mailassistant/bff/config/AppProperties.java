package com.mailassistant.bff.config;

import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

@ConfigurationProperties("app")
public record AppProperties(
        @DefaultValue Exchange exchange,
        @DefaultValue Wia wia,
        @DefaultValue Ad ad,
        @DefaultValue Backend backend,
        @DefaultValue Cors cors,
        @DefaultValue Dev dev) {

    /**
     * @param allowedMetadataHosts    token'daki amurl için izinli Exchange host adları
     * @param allowedAudiencePrefixes token'daki aud için izinli add-in URL önekleri
     */
    public record Exchange(
            @DefaultValue({}) List<String> allowedMetadataHosts,
            @DefaultValue({}) List<String> allowedAudiencePrefixes,
            @DefaultValue("300") long clockSkewSeconds) {}

    public record Wia(@DefaultValue("false") boolean enabled, String servicePrincipal, String keytabLocation) {}

    /**
     * @param sicilAttribute  sicilin tutulduğu AD alanı
     * @param requiredGroupDn doluysa kullanıcı bu grubun (doğrudan) üyesi olmalıdır
     */
    public record Ad(
            String url,
            String base,
            String userDn,
            String password,
            @DefaultValue("employeeID") String sicilAttribute,
            String requiredGroupDn) {}

    public record Backend(@DefaultValue("http://localhost:8082") String baseUrl, String apiKey) {}

    public record Cors(@DefaultValue({}) List<String> allowedOrigins) {}

    /** Yalnızca "dev" profilinde kullanılan sahte kullanıcı. */
    public record Dev(
            @DefaultValue("devuser") String username,
            @DefaultValue("dev.user@example.local") String email,
            @DefaultValue("D00001") String sicil,
            @DefaultValue("Dev User") String displayName) {}
}
