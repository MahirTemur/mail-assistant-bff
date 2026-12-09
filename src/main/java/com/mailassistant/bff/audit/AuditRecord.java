package com.mailassistant.bff.audit;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;

/**
 * "Bu işleme hangi kimlik doğrulamasına dayanarak izin verildi?" sorusunun kaydı.
 * Token'ın kendisi saklanmaz; SHA-256 özeti ve doğrulanmış alanları saklanır.
 */
@Entity
@Table(name = "audit_record")
public class AuditRecord {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private Instant createdAt;

    @Column(nullable = false, length = 32)
    private String action;

    @Column(nullable = false, length = 16)
    private String outcome;

    @Column(length = 128)
    private String username;

    @Column(length = 320)
    private String email;

    @Column(length = 64)
    private String sicil;

    @Column(length = 128)
    private String msexchuid;

    @Column(length = 512)
    private String metadataUrl;

    @Column(length = 64)
    private String tokenSha256;

    private Instant tokenNotBefore;
    private Instant tokenExpiresAt;

    @Column(length = 512)
    private String itemId;

    @Column(length = 64)
    private String remoteAddress;

    @Column(length = 500)
    private String detail;

    protected AuditRecord() {}

    public AuditRecord(String action, String outcome) {
        this.createdAt = Instant.now();
        this.action = action;
        this.outcome = outcome;
    }

    public Long getId() { return id; }
    public Instant getCreatedAt() { return createdAt; }
    public String getAction() { return action; }
    public String getOutcome() { return outcome; }
    public String getUsername() { return username; }
    public void setUsername(String v) { this.username = v; }
    public String getEmail() { return email; }
    public void setEmail(String v) { this.email = v; }
    public String getSicil() { return sicil; }
    public void setSicil(String v) { this.sicil = v; }
    public String getMsexchuid() { return msexchuid; }
    public void setMsexchuid(String v) { this.msexchuid = v; }
    public String getMetadataUrl() { return metadataUrl; }
    public void setMetadataUrl(String v) { this.metadataUrl = v; }
    public String getTokenSha256() { return tokenSha256; }
    public void setTokenSha256(String v) { this.tokenSha256 = v; }
    public Instant getTokenNotBefore() { return tokenNotBefore; }
    public void setTokenNotBefore(Instant v) { this.tokenNotBefore = v; }
    public Instant getTokenExpiresAt() { return tokenExpiresAt; }
    public void setTokenExpiresAt(Instant v) { this.tokenExpiresAt = v; }
    public String getItemId() { return itemId; }
    public void setItemId(String v) { this.itemId = v; }
    public String getRemoteAddress() { return remoteAddress; }
    public void setRemoteAddress(String v) { this.remoteAddress = v; }
    public String getDetail() { return detail; }
    public void setDetail(String v) { this.detail = v; }
}
