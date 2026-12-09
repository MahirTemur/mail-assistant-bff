package com.mailassistant.bff.web;

import com.mailassistant.bff.audit.AuditService;
import com.mailassistant.bff.security.ForbiddenException;
import com.mailassistant.bff.security.InvalidTokenException;
import com.mailassistant.bff.web.Dtos.ErrorResponse;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.client.RestClientException;

@RestControllerAdvice
public class ApiExceptionHandler {
    private static final Logger log = LoggerFactory.getLogger(ApiExceptionHandler.class);
    private final AuditService audit;

    public ApiExceptionHandler(AuditService audit) {
        this.audit = audit;
    }

    @ExceptionHandler(InvalidTokenException.class)
    ResponseEntity<ErrorResponse> invalidToken(InvalidTokenException e, HttpServletRequest http) {
        log.warn("Exchange token reddedildi: {}", e.getMessage());
        audit.denied(http.getRequestURI(), UserContextResolver.currentUsername(), e.getMessage(), http.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(new ErrorResponse("Outlook oturumu doğrulanamadı: " + e.getMessage()));
    }

    @ExceptionHandler(ForbiddenException.class)
    ResponseEntity<ErrorResponse> forbidden(ForbiddenException e, HttpServletRequest http) {
        audit.denied(http.getRequestURI(), UserContextResolver.currentUsername(), e.getMessage(), http.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body(new ErrorResponse(e.getMessage()));
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    ResponseEntity<ErrorResponse> invalidBody(MethodArgumentNotValidException e) {
        return ResponseEntity.badRequest().body(new ErrorResponse("İstek geçersiz"));
    }

    @ExceptionHandler(RestClientException.class)
    ResponseEntity<ErrorResponse> backendFailure(RestClientException e) {
        log.error("Backend çağrısı başarısız", e);
        return ResponseEntity.status(HttpStatus.BAD_GATEWAY)
                .body(new ErrorResponse("Servis şu anda yanıt veremiyor"));
    }
}
