package com.mailassistant.bff.web;

import com.mailassistant.bff.directory.DirectoryUser;
import com.mailassistant.bff.security.ExchangeIdentity;

/** Bir istek için doğrulanmış kimlik: Windows kullanıcısı + AD kaydı + Exchange oturumu. */
public record UserContext(String username, DirectoryUser directory, ExchangeIdentity exchange) {}
