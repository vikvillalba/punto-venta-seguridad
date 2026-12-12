package com.curso.pv.security;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Date;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * JWT (ADR-0017): reglas de ServicioJwt, sin Spring ni base de datos.
 *
 * Cada prueba de "rechaza" arma un token como lo haria un atacante: sin firma (alg none),
 * con el payload cambiado, con otro algoritmo, con otro secreto, vencido o revocado.
 * Si ServicioJwt solo decodificara el token sin verificarlo, todas fallarian.
 */
class ServicioJwtTest {

    // 64 bytes: alcanza tambien para firmar con HS512 en la prueba de algoritmo cambiado
    private static final String SECRETO = "secreto-de-pruebas-0123456789-abcdefghijklmnopqrstuvwxyz-ABCDEFGH";
    private static final Instant AHORA = Instant.parse("2026-12-11T20:00:00Z");

    private final ServicioJwt jwt = new ServicioJwt(SECRETO, Clock.fixed(AHORA, ZoneOffset.UTC));

    private static UserDetails vendedor() {
        return User.withUsername("vendedor").password("$2a$10$hashDeLaBaseDeDatos.............................")
                .authorities("ROL_VENDEDOR").build();
    }

    private static String b64(String json) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    @DisplayName("Un token emitido es valido y trae usuario, roles y fechas")
    void emiteYValida() {
        ServicioJwt.TokenValido token = jwt.validar(jwt.emitir(vendedor())).orElseThrow();

        assertThat(token.username()).isEqualTo("vendedor");
        assertThat(token.roles()).containsExactly("ROL_VENDEDOR");
        assertThat(token.expira()).isEqualTo(AHORA.plus(Duration.ofMinutes(15)));
        assertThat(token.huella()).isEqualTo(jwt.huella(vendedor().getPassword()));
    }

    @Test
    @DisplayName("El token no lleva la contrasena ni su hash (el payload es legible)")
    void payloadSinSecretos() {
        String payload = new String(Base64.getUrlDecoder().decode(jwt.emitir(vendedor()).split("\\.")[1]),
                StandardCharsets.UTF_8);

        assertThat(payload).contains("vendedor", "ROL_VENDEDOR", "punto-venta")
                .doesNotContain("$2a$", "hashDeLaBaseDeDatos", "password");
    }

    @Test
    @DisplayName("Rechaza un token sin firma (alg: none)")
    void rechazaAlgNone() {
        String claims = "{\"sub\":\"admin\",\"roles\":[\"ROL_ADMIN\"],\"ver\":\"x\",\"iss\":\"punto-venta\","
                + "\"jti\":\"1\",\"iat\":" + AHORA.getEpochSecond() + ",\"exp\":" + AHORA.plusSeconds(600).getEpochSecond() + "}";
        String sinFirma = b64("{\"alg\":\"none\",\"typ\":\"JWT\"}") + "." + b64(claims) + ".";

        assertThat(jwt.validar(sinFirma)).isEmpty();
    }

    @Test
    @DisplayName("Rechaza un token con el payload cambiado (vendedor que se pone ROL_ADMIN)")
    void rechazaPayloadAlterado() {
        String[] partes = jwt.emitir(vendedor()).split("\\.");
        String payload = new String(Base64.getUrlDecoder().decode(partes[1]), StandardCharsets.UTF_8)
                .replace("ROL_VENDEDOR", "ROL_ADMIN");
        String alterado = partes[0] + "." + b64(payload) + "." + partes[2];

        assertThat(jwt.validar(alterado)).isEmpty();
    }

    @Test
    @DisplayName("Rechaza un token firmado con otro secreto")
    void rechazaOtroSecreto() {
        ServicioJwt otro = new ServicioJwt("otro-secreto-distinto-de-32-bytes-o-mas-xxxxxxxx", Clock.fixed(AHORA, ZoneOffset.UTC));

        assertThat(jwt.validar(otro.emitir(vendedor()))).isEmpty();
    }

    @Test
    @DisplayName("Rechaza un token firmado con otro algoritmo (HS512), aunque el secreto sea el mismo")
    void rechazaOtroAlgoritmo() throws Exception {
        SignedJWT hs512 = new SignedJWT(new JWSHeader(JWSAlgorithm.HS512), claimsValidos().build());
        hs512.sign(new MACSigner(SECRETO.getBytes(StandardCharsets.UTF_8)));

        assertThat(jwt.validar(hs512.serialize())).isEmpty();
    }

    @Test
    @DisplayName("Rechaza un token de otro emisor")
    void rechazaOtroEmisor() throws Exception {
        SignedJWT token = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claimsValidos().issuer("otro-sistema").build());
        token.sign(new MACSigner(SECRETO.getBytes(StandardCharsets.UTF_8)));

        assertThat(jwt.validar(token.serialize())).isEmpty();
    }

    @Test
    @DisplayName("Rechaza un token vencido (emitido hace 16 minutos)")
    void rechazaVencido() {
        ServicioJwt deAntes = new ServicioJwt(SECRETO, Clock.fixed(AHORA.minus(Duration.ofMinutes(16)), ZoneOffset.UTC));

        assertThat(jwt.validar(deAntes.emitir(vendedor()))).isEmpty();
    }

    @Test
    @DisplayName("Un token revocado (logout) ya no sirve")
    void rechazaRevocado() {
        String token = jwt.emitir(vendedor());
        jwt.revocar(jwt.validar(token).orElseThrow());

        assertThat(jwt.validar(token)).isEmpty();
        assertThat(jwt.validar(jwt.emitir(vendedor()))).isPresent(); // un login nuevo si sirve
    }

    @ParameterizedTest(name = "rechaza \"{0}\"")
    @DisplayName("Rechaza basura")
    @ValueSource(strings = {"", "abc", "a.b.c", "eyJhbGciOiJIUzI1NiJ9..firma"})
    void rechazaBasura(String token) {
        assertThat(jwt.validar(token)).isEmpty();
    }

    @Test
    @DisplayName("La huella cambia si cambia la contrasena (sus tokens viejos dejan de servir)")
    void huellaCambiaConLaContrasena() {
        assertThat(jwt.huella("$2a$10$hashViejo")).isNotEqualTo(jwt.huella("$2a$10$hashNuevo"))
                .doesNotContain("hashViejo");
    }

    @Test
    @DisplayName("Renueva solo cuando ya paso la mitad de la vigencia")
    void renovacion() {
        ServicioJwt.TokenValido nuevo = jwt.validar(jwt.emitir(vendedor())).orElseThrow();
        ServicioJwt hace10min = new ServicioJwt(SECRETO, Clock.fixed(AHORA.minus(Duration.ofMinutes(10)), ZoneOffset.UTC));
        ServicioJwt.TokenValido viejo = jwt.validar(hace10min.emitir(vendedor())).orElseThrow();

        assertThat(jwt.convieneRenovar(nuevo)).isFalse();
        assertThat(jwt.convieneRenovar(viejo)).isTrue();
    }

    @ParameterizedTest(name = "no arranca con \"{0}\"")
    @DisplayName("No arranca con un secreto corto, vacio o el de ejemplo de .env.example")
    @ValueSource(strings = {"", "corto", "cambiar-por-una-clave-larga-y-aleatoria"})
    void secretoInvalido(String secreto) {
        assertThatThrownBy(() -> new ServicioJwt(secreto, Clock.systemUTC()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("JWT_SECRET");
    }

    @Test
    @DisplayName("La cookie es HttpOnly, Secure, SameSite=Strict y solo para /api")
    void cookieSegura() {
        String cookie = jwt.cookie("abc").toString();
        String vacia = jwt.cookieVacia().toString();

        assertThat(cookie).startsWith("PVTOKEN=abc").contains("HttpOnly", "Secure", "SameSite=Strict", "Path=/api")
                .doesNotContain("Max-Age");
        assertThat(vacia).startsWith("PVTOKEN=;").contains("Max-Age=0");
    }

    private static JWTClaimsSet.Builder claimsValidos() {
        return new JWTClaimsSet.Builder()
                .subject("vendedor").issuer("punto-venta").jwtID("x")
                .issueTime(Date.from(AHORA)).expirationTime(Date.from(AHORA.plusSeconds(600)))
                .claim("roles", List.of("ROL_VENDEDOR")).claim("ver", "x");
    }
}
