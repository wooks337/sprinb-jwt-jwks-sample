package com.example.springjwksjwtsample.security;

import com.nimbusds.jose.JWSHeader;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import java.util.stream.Collectors;

@Service
public class TokenService {

    private final JwtEncoder encoder;
    private final String issuer;
    private final Duration accessTtl;
    private final Duration refreshTtl;
    private final String kid;

    public TokenService(
            JwtEncoder encoder,
            @Value("${app.jwt.issuer}") String issuer,
            @Value("${app.jwt.access-token-ttl}") Duration accessTtl,
            @Value("${app.jwt.refresh-token-ttl}") Duration refreshTtl,
            @Value("${app.jwt.kid}") String kid) {
        this.encoder = encoder;
        this.issuer = issuer;
        this.accessTtl = accessTtl;
        this.refreshTtl = refreshTtl;
        this.kid = kid;
    }


    public String createAccessToken(Authentication auth) {
        Instant now = Instant.now();
        String scope = auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.joining(" "));

        var claims = JwtClaimsSet.builder()
                .issuer(issuer)
                .issuedAt(now)
                .expiresAt(now.plus(accessTtl))
                .subject(auth.getName())
                .claim("scope", scope)      // 혹은 "roles"
                .id(UUID.randomUUID().toString())
                .build();

        var header = JwsHeader.with(SignatureAlgorithm.RS256)
                .keyId(kid).build();

        return encoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
        //return encoder.encode(JwtEncoderParameters.from(claims)).getTokenValue();
    }

    public String createRefreshToken(String subject) {
        Instant now = Instant.now();
        var claims = JwtClaimsSet.builder()
                .issuer(issuer)
                .issuedAt(now)
                .expiresAt(now.plus(refreshTtl))
                .subject(subject)
                .claim("typ", "refresh")
                .id(UUID.randomUUID().toString())
                .build();

        var header = JwsHeader.with(SignatureAlgorithm.RS256)
                .keyId(kid).build();

        return encoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
        //return encoder.encode(JwtEncoderParameters.from(claims)).getTokenValue();
    }


    public long getAccessTtlSeconds() {
        return accessTtl.toSeconds();
    }

}
