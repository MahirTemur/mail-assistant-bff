package com.mailassistant.bff.security;

import java.net.URI;
import java.security.cert.X509Certificate;
import java.util.List;

public interface SigningKeyProvider {
    /** Exchange authentication metadata belgesindeki imzalama sertifikaları. */
    List<X509Certificate> signingCertificates(URI metadataUrl, boolean forceRefresh);
}
