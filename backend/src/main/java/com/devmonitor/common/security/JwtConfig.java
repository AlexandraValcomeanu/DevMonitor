package com.devmonitor.common.security;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.converter.RsaKeyConverters;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtAudienceValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;

@Configuration
@EnableConfigurationProperties({
        JwtProperties.class,
        RefreshTokenProperties.class
})
public class JwtConfig {

    @Bean
    public KeyPair jwtKeyPair(JwtProperties properties) throws IOException {

        Path keyDirectory = Path.of(properties.keyDirectory());

        Path publicKeyPath = keyDirectory.resolve("public.pem");
        Path privateKeyPath = keyDirectory.resolve("private.pem");

        try (
                var publicKeyStream = Files.newInputStream(publicKeyPath);
                var privateKeyStream = Files.newInputStream(privateKeyPath)
        ) {
            RSAPublicKey publicKey = RsaKeyConverters.x509()
                    .convert(publicKeyStream);

            RSAPrivateKey privateKey = RsaKeyConverters.pkcs8()
                    .convert(privateKeyStream);

            if (publicKey == null || privateKey == null) {
                throw new IllegalStateException("Invalid RSA keys");
            }

            if (!publicKey.getModulus().equals(privateKey.getModulus())) {
                throw new IllegalStateException("RSA keys do not match");
            }

            return new KeyPair(publicKey, privateKey);
        }
    }

    @Bean
    public JwtEncoder jwtEncoder(KeyPair jwtKeyPair) {

        return NimbusJwtEncoder.withKeyPair(
                        (RSAPublicKey) jwtKeyPair.getPublic(),
                        (RSAPrivateKey) jwtKeyPair.getPrivate()
                )
                .algorithm(SignatureAlgorithm.RS256)
                .build();
    }

    @Bean
    public JwtDecoder jwtDecoder(
            KeyPair jwtKeyPair,
            JwtProperties properties
    ) {
        NimbusJwtDecoder decoder = NimbusJwtDecoder
                .withPublicKey((RSAPublicKey) jwtKeyPair.getPublic())
                .signatureAlgorithm(SignatureAlgorithm.RS256)
                .build();

        JwtTimestampValidator timestampValidator =
                new JwtTimestampValidator(Duration.ofSeconds(30));

        timestampValidator.setAllowEmptyExpiryClaim(false);

        decoder.setJwtValidator(
                new DelegatingOAuth2TokenValidator<>(
                        timestampValidator,
                        new JwtIssuerValidator(properties.issuer()),
                        new JwtAudienceValidator(properties.audience())
                )
        );

        return decoder;
    }
}