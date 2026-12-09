package com.mailassistant.bff.directory;

public record DirectoryUser(String username, String email, String sicil, String displayName, boolean authorized) {}
