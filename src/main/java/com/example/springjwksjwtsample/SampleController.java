package com.example.springjwksjwtsample;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api")
public class SampleController {

    @GetMapping("/public/ping")
    public Map<String, String> ping() { return Map.of("pong", "ok"); }

    @GetMapping("/me")
    public Map<String, Object> me(@AuthenticationPrincipal Jwt jwt) {
        return Map.of(
            "sub", jwt.getSubject(),
            "scope", jwt.getClaimAsString("scope"),
            "exp", jwt.getExpiresAt()
        );
    }

}
