package com.mailassistant.bff.security;

import com.mailassistant.bff.config.AppProperties;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.FileSystemResource;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.kerberos.authentication.KerberosServiceAuthenticationProvider;
import org.springframework.security.kerberos.authentication.sun.SunJaasKerberosTicketValidator;
import org.springframework.security.kerberos.web.authentication.SpnegoAuthenticationProcessingFilter;
import org.springframework.security.kerberos.web.authentication.SpnegoEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.www.BasicAuthenticationFilter;

/**
 * Windows Integrated Authentication (Kerberos / SPNEGO).
 * Gerekenler: BFF host adı için bir SPN (HTTP/bff.sirket.local@REALM) ve o hesabın keytab dosyası.
 */
@Configuration
@ConditionalOnProperty(name = "app.wia.enabled", havingValue = "true")
public class WiaSecurityConfig {

    @Bean
    SunJaasKerberosTicketValidator ticketValidator(AppProperties props) {
        SunJaasKerberosTicketValidator v = new SunJaasKerberosTicketValidator();
        v.setServicePrincipal(props.wia().servicePrincipal());
        v.setKeyTabLocation(new FileSystemResource(props.wia().keytabLocation()));
        return v;
    }

    @Bean
    AuthenticationManager authenticationManager(SunJaasKerberosTicketValidator validator) {
        KerberosServiceAuthenticationProvider provider = new KerberosServiceAuthenticationProvider();
        provider.setTicketValidator(validator);
        // Yetki ve kullanıcı bilgisi (mail, sicil) istek anında AD'den okunur.
        provider.setUserDetailsService(
                name -> new User(name, "", AuthorityUtils.createAuthorityList("ROLE_USER")));
        return new ProviderManager(provider);
    }

    @Bean
    SecurityFilterChain wiaFilterChain(HttpSecurity http, AuthenticationManager am) throws Exception {
        SpnegoAuthenticationProcessingFilter spnego = new SpnegoAuthenticationProcessingFilter();
        spnego.setAuthenticationManager(am);
        http.cors(Customizer.withDefaults())
                // Oturum çerezi yok; her istek ayrıca imzalı Exchange token'ı ve yalnızca izinli
                // origin'den gönderilebilen özel bir başlık taşımak zorunda.
                .csrf(csrf -> csrf.disable())
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .exceptionHandling(e -> e.authenticationEntryPoint(new SpnegoEntryPoint()))
                .authorizeHttpRequests(a -> a.requestMatchers(HttpMethod.OPTIONS, "/**")
                        .permitAll()
                        .anyRequest()
                        .authenticated())
                .addFilterBefore(spnego, BasicAuthenticationFilter.class);
        return http.build();
    }
}
