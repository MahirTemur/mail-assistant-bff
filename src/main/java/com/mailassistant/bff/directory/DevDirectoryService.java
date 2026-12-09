package com.mailassistant.bff.directory;

import com.mailassistant.bff.config.AppProperties;
import java.util.Optional;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;

@Service
@Profile("dev")
@ConditionalOnProperty(name = "app.wia.enabled", havingValue = "false", matchIfMissing = true)
public class DevDirectoryService implements DirectoryService {
    private final AppProperties.Dev dev;

    public DevDirectoryService(AppProperties props) {
        this.dev = props.dev();
    }

    @Override
    public Optional<DirectoryUser> find(String samAccountName) {
        return Optional.of(new DirectoryUser(samAccountName, dev.email(), dev.sicil(), dev.displayName(), true));
    }
}
