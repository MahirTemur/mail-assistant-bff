package com.mailassistant.bff.directory;

import java.util.Optional;

public interface DirectoryService {
    Optional<DirectoryUser> find(String samAccountName);
}
