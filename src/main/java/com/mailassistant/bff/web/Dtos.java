package com.mailassistant.bff.web;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.util.List;

public final class Dtos {
    private Dtos() {}

    public record Mail(
            @Size(max = 512) String itemId,
            @Size(max = 1000) String subject,
            @Size(max = 500) String from,
            @NotBlank @Size(max = 200_000) String body) {}

    public record ChatMessage(
            @NotNull @Pattern(regexp = "user|assistant") String role,
            @NotBlank @Size(max = 4000) String content) {}

    public record SummarizeRequest(@NotNull @Valid Mail mail) {}

    public record SummarizeResponse(String summary) {}

    public record ChatRequest(
            @NotNull @Valid Mail mail,
            @NotEmpty @Size(max = 40) List<@Valid ChatMessage> messages) {}

    public record ChatResponse(String answer) {}

    public record SessionResponse(String username, String email, String sicil, String displayName) {}

    public record ErrorResponse(String message) {}
}
