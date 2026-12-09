package com.mailassistant.bff.audit;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;

/** Exchange kimliği (msexchuid) ile Windows kullanıcısının ilk görüldüğü andaki eşleşmesi. */
@Entity
@Table(name = "identity_binding")
public class IdentityBinding {
    @Id
    @Column(length = 128)
    private String msexchuid;

    @Column(nullable = false, length = 128)
    private String username;

    @Column(nullable = false)
    private Instant firstSeenAt;

    protected IdentityBinding() {}

    public IdentityBinding(String msexchuid, String username) {
        this.msexchuid = msexchuid;
        this.username = username;
        this.firstSeenAt = Instant.now();
    }

    public String getMsexchuid() { return msexchuid; }
    public String getUsername() { return username; }
    public Instant getFirstSeenAt() { return firstSeenAt; }
}
