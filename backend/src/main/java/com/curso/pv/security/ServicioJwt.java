package com.curso.pv.security;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.springframework.http.ResponseCookie;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * JWT (ADR-0017): emite y valida los tokens con los que el navegador se autentica.
 *
 * - Firma HS256 con app.jwt-secret (JWT_SECRET en .env). El secreto debe tener al menos
 *   32 bytes (256 bits, lo que pide HS256) y no puede ser el valor de ejemplo de
 *   .env.example: si no, el backend no arranca.
 * - El token viaja SOLO en la cookie PVTOKEN (HttpOnly, Secure, SameSite=Strict,
 *   Path=/api): JavaScript no la puede leer, asi que un XSS no se lo roba, y nunca
 *   aparece en el cuerpo de una respuesta ni en localStorage.
 * - Claims: sub (usuario), roles, ver (huella de la contrasena), iss, iat, exp (15 min) y
 *   jti (id unico, para poder revocarlo). No lleva la contrasena ni su hash: el payload
 *   de un JWT es base64, cualquiera lo lee.
 * - Al validar se rechaza: otro algoritmo (incluido "none"), firma que no coincide,
 *   otro emisor, token vencido o emitido en el futuro, y tokens revocados (logout).
 */
public class ServicioJwt {

    public static final String COOKIE = "PVTOKEN";
    static final Duration VIGENCIA = Duration.ofMinutes(15);
    static final String EMISOR = "punto-venta";
    private static final Duration TOLERANCIA_RELOJ = Duration.ofSeconds(30);
    private static final int BYTES_MINIMOS = 32;

    /** Lo que se sabe de un token que paso todas las validaciones. */
    public record TokenValido(String username, Set<String> roles, String huella, String jti,
                              Instant emitido, Instant expira) {
    }

    private final byte[] secreto;
    private final MACSigner firmador;
    private final MACVerifier verificador;
    private final Clock reloj;

    // Tokens revocados por logout, hasta que vencen solos (jti -> vencimiento)
    private final Map<String, Instant> revocados = new ConcurrentHashMap<>();

    public ServicioJwt(String secreto, Clock reloj) {
        if (secreto == null || secreto.isBlank() || secreto.startsWith("cambiar-por")) {
            throw new IllegalStateException(
                    "JWT_SECRET no esta configurado (o es el valor de ejemplo). Generalo con: openssl rand -base64 48");
        }
        this.secreto = secreto.getBytes(StandardCharsets.UTF_8);
        if (this.secreto.length < BYTES_MINIMOS) {
            throw new IllegalStateException(
                    "JWT_SECRET debe tener al menos " + BYTES_MINIMOS + " bytes para HS256; tiene " + this.secreto.length);
        }
        try {
            this.firmador = new MACSigner(this.secreto);
            this.verificador = new MACVerifier(this.secreto);
        } catch (JOSEException error) {
            throw new IllegalStateException("JWT_SECRET no sirve para HS256", error);
        }
        this.reloj = reloj;
    }

    /** Emite un token para el usuario tal como esta hoy en la base. */
    public String emitir(UserDetails usuario) {
        Instant ahora = reloj.instant();
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .subject(usuario.getUsername())
                .issuer(EMISOR)
                .issueTime(Date.from(ahora))
                .expirationTime(Date.from(ahora.plus(VIGENCIA)))
                .jwtID(UUID.randomUUID().toString())
                .claim("roles", List.copyOf(roles(usuario)))
                .claim("ver", huella(usuario.getPassword()))
                .build();
        SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claims);
        try {
            jwt.sign(firmador);
        } catch (JOSEException error) {
            throw new IllegalStateException("No se pudo firmar el JWT", error);
        }
        return jwt.serialize();
    }

    /** Valida firma, algoritmo, emisor, fechas y revocacion. Vacio si algo falla. */
    public Optional<TokenValido> validar(String token) {
        if (token == null || token.isBlank()) {
            return Optional.empty();
        }
        try {
            // SignedJWT.parse rechaza alg "none" (no es un algoritmo de firma)
            SignedJWT jwt = SignedJWT.parse(token);
            // Solo HS256: evita que se acepte un token firmado con otro algoritmo
            if (!JWSAlgorithm.HS256.equals(jwt.getHeader().getAlgorithm()) || !jwt.verify(verificador)) {
                return Optional.empty();
            }
            JWTClaimsSet claims = jwt.getJWTClaimsSet();
            Instant ahora = reloj.instant();
            Date emitido = claims.getIssueTime();
            Date expira = claims.getExpirationTime();
            List<String> roles = claims.getStringListClaim("roles");
            String huella = claims.getStringClaim("ver");
            if (!EMISOR.equals(claims.getIssuer()) || claims.getSubject() == null || claims.getJWTID() == null
                    || emitido == null || expira == null || roles == null || huella == null
                    || !expira.toInstant().isAfter(ahora)
                    || emitido.toInstant().isAfter(ahora.plus(TOLERANCIA_RELOJ))
                    || revocados.containsKey(claims.getJWTID())) {
                return Optional.empty();
            }
            return Optional.of(new TokenValido(claims.getSubject(), new TreeSet<>(roles), huella,
                    claims.getJWTID(), emitido.toInstant(), expira.toInstant()));
        } catch (ParseException | JOSEException | IllegalStateException error) {
            return Optional.empty();
        }
    }

    /** Logout: el token deja de servir aunque todavia no venza. */
    public void revocar(TokenValido token) {
        Instant ahora = reloj.instant();
        revocados.values().removeIf(vence -> !vence.isAfter(ahora)); // ya vencidos: no hace falta recordarlos
        revocados.put(token.jti(), token.expira());
    }

    /** true si ya paso la mitad de la vigencia: conviene emitir uno nuevo. */
    public boolean convieneRenovar(TokenValido token) {
        return Duration.between(reloj.instant(), token.expira()).compareTo(VIGENCIA.dividedBy(2)) < 0;
    }

    /**
     * Huella de la contrasena: HMAC del hash con el secreto. Si el usuario cambia su
     * contrasena, la huella cambia y sus tokens anteriores dejan de servir. No revela el
     * hash (sin el secreto no se puede calcular ni comparar).
     */
    public String huella(String hashContrasena) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secreto, "HmacSHA256"));
            byte[] firma = mac.doFinal((hashContrasena == null ? "" : hashContrasena).getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(firma).substring(0, 22);
        } catch (GeneralSecurityException error) {
            throw new IllegalStateException(error);
        }
    }

    /** Solo los roles de la aplicacion (ROL_...); Spring agrega otras autoridades al autenticar. */
    public static Set<String> roles(UserDetails usuario) {
        Set<String> roles = new TreeSet<>();
        for (GrantedAuthority autoridad : usuario.getAuthorities()) {
            if (autoridad.getAuthority() != null && autoridad.getAuthority().startsWith("ROL_")) {
                roles.add(autoridad.getAuthority());
            }
        }
        return roles;
    }

    /** Cookie con el token. Sin Max-Age: se borra al cerrar el navegador; el exp manda. */
    public ResponseCookie cookie(String token) {
        return base(token).build();
    }

    /** Cookie vacia y vencida: el navegador borra PVTOKEN. */
    public ResponseCookie cookieVacia() {
        return base("").maxAge(Duration.ZERO).build();
    }

    private static ResponseCookie.ResponseCookieBuilder base(String valor) {
        return ResponseCookie.from(COOKIE, valor)
                .httpOnly(true)
                .secure(true)
                .sameSite("Strict")
                .path("/api");
    }
}
