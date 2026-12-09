package com.mailassistant.bff.backend;

import com.mailassistant.bff.config.AppProperties;
import com.mailassistant.bff.web.Dtos.ChatRequest;
import com.mailassistant.bff.web.Dtos.ChatResponse;
import com.mailassistant.bff.web.Dtos.SummarizeRequest;
import com.mailassistant.bff.web.Dtos.SummarizeResponse;
import com.mailassistant.bff.web.UserContext;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

/** Yetkilendirilmiş isteği backend'e iletir. Backend yalnızca BFF'ten gelen çağrıları kabul eder. */
@Component
public class BackendClient {
    private final RestClient client;

    public BackendClient(RestClient.Builder builder, AppProperties props) {
        this.client = builder.baseUrl(props.backend().baseUrl())
                .defaultHeader("X-Internal-Api-Key", props.backend().apiKey() == null ? "" : props.backend().apiKey())
                .build();
    }

    public SummarizeResponse summarize(SummarizeRequest request, UserContext user) {
        return post("/internal/summarize", request, user, SummarizeResponse.class);
    }

    public ChatResponse chat(ChatRequest request, UserContext user) {
        return post("/internal/chat", request, user, ChatResponse.class);
    }

    private <T> T post(String path, Object body, UserContext user, Class<T> type) {
        return client.post()
                .uri(path)
                .contentType(MediaType.APPLICATION_JSON)
                .header("X-User-Sicil", user.directory().sicil())
                .body(body)
                .retrieve()
                .body(type);
    }
}
