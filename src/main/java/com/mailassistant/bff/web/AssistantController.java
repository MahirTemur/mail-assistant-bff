package com.mailassistant.bff.web;

import com.mailassistant.bff.audit.AuditService;
import com.mailassistant.bff.backend.BackendClient;
import com.mailassistant.bff.web.Dtos.ChatRequest;
import com.mailassistant.bff.web.Dtos.ChatResponse;
import com.mailassistant.bff.web.Dtos.SessionResponse;
import com.mailassistant.bff.web.Dtos.SummarizeRequest;
import com.mailassistant.bff.web.Dtos.SummarizeResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class AssistantController {
    private final UserContextResolver users;
    private final AuditService audit;
    private final BackendClient backend;

    public AssistantController(UserContextResolver users, AuditService audit, BackendClient backend) {
        this.users = users;
        this.audit = audit;
        this.backend = backend;
    }

    /** UI açılışta çağırır; başarısızsa panel kilitli kalır. */
    @GetMapping("/session")
    public SessionResponse session(HttpServletRequest http) {
        UserContext user = users.resolve(http);
        audit.allowed("SESSION", user, null, http.getRemoteAddr());
        var d = user.directory();
        return new SessionResponse(user.username(), d.email(), d.sicil(), d.displayName());
    }

    @PostMapping("/summarize")
    public SummarizeResponse summarize(@Valid @RequestBody SummarizeRequest request, HttpServletRequest http) {
        UserContext user = users.resolve(http);
        audit.allowed("SUMMARIZE", user, request.mail().itemId(), http.getRemoteAddr());
        return backend.summarize(request, user);
    }

    @PostMapping("/chat")
    public ChatResponse chat(@Valid @RequestBody ChatRequest request, HttpServletRequest http) {
        UserContext user = users.resolve(http);
        audit.allowed("CHAT", user, request.mail().itemId(), http.getRemoteAddr());
        return backend.chat(request, user);
    }
}
