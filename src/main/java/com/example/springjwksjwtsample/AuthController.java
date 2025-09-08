package com.example.springjwksjwtsample;


import com.example.springjwksjwtsample.security.TokenService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthenticationManager authManager;
    private final TokenService tokens;
    private final JwtDecoder jwtDecoder;

    public AuthController(AuthenticationManager authManager, TokenService tokens, JwtDecoder jwtDecoder) {
        this.authManager = authManager;
        this.tokens = tokens;
        this.jwtDecoder = jwtDecoder;
    }

    public record LoginReq(@NotBlank String username, @NotBlank String password) {}
    public record TokenRes(String access_token, long expires_in, String refresh_token, String token_type) {}
    public record RefreshReq(@NotBlank String refresh_token) {}

    @PostMapping("/token")
    public TokenRes token(@RequestBody @Valid LoginReq req) {
        var auth = authManager.authenticate(
            new UsernamePasswordAuthenticationToken(req.username(), req.password())
        );

        var access  = tokens.createAccessToken(auth);
        var refresh = tokens.createRefreshToken(auth.getName());

        return new TokenRes(access, tokens.getAccessTtlSeconds(), refresh, "Bearer");
    }

    @PostMapping("/refresh")
    public TokenRes refresh(@RequestBody @Valid RefreshReq req) {
        Jwt jwt = jwtDecoder.decode(req.refresh_token());
        if (!"refresh".equals(jwt.getClaimAsString("typ"))) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid refresh token");
        }
        var username = jwt.getSubject();
        var auth = new UsernamePasswordAuthenticationToken(
            username, null, List.of(new SimpleGrantedAuthority("ROLE_USER"))
        );

        var access = tokens.createAccessToken(auth);
        return new TokenRes(access, tokens.getAccessTtlSeconds(), req.refresh_token(), "Bearer");
    }


}
