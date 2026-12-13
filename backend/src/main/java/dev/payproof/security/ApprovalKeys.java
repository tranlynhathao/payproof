package dev.payproof.security;

import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Optional;

/**
 * Approval keys are ECDSA P-256 keys. The browser keeps the private key
 * (WebCrypto, non-extractable); the server stores the public key and checks
 * signatures with the JDK's standard provider. Signatures use the IEEE P1363
 * format (r || s, 64 bytes), which is what WebCrypto produces.
 */
public final class ApprovalKeys {

	private static final ECParameterSpec P256 = p256();

	private ApprovalKeys() {
	}

	/** Parses a SubjectPublicKeyInfo (DER) and accepts only a canonical P-256 public key. */
	public static Optional<ECPublicKey> parse(byte[] der) {
		if (der == null || der.length == 0 || der.length > 200) {
			return Optional.empty();
		}
		try {
			PublicKey key = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(der));
			if (!(key instanceof ECPublicKey ec)) {
				return Optional.empty();
			}
			ECParameterSpec p = ec.getParams();
			boolean isP256 = p.getCurve().equals(P256.getCurve()) && p.getGenerator().equals(P256.getGenerator())
					&& p.getOrder().equals(P256.getOrder()) && p.getCofactor() == P256.getCofactor();
			if (!isP256 || !Arrays.equals(key.getEncoded(), der)) {
				return Optional.empty();
			}
			return Optional.of(ec);
		}
		catch (GeneralSecurityException | IllegalArgumentException e) {
			return Optional.empty();
		}
	}

	/** True only for a valid 64-byte P1363 signature of {@code payload} (UTF-8) by {@code key}. */
	public static boolean verify(ECPublicKey key, String payload, byte[] signature) {
		if (signature == null || signature.length != 64) {
			return false;
		}
		try {
			Signature verifier = Signature.getInstance("SHA256withECDSAinP1363Format");
			verifier.initVerify(key);
			verifier.update(payload.getBytes(StandardCharsets.UTF_8));
			return verifier.verify(signature);
		}
		catch (GeneralSecurityException e) {
			return false;
		}
	}

	private static ECParameterSpec p256() {
		try {
			AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
			params.init(new ECGenParameterSpec("secp256r1"));
			return params.getParameterSpec(ECParameterSpec.class);
		}
		catch (GeneralSecurityException e) {
			throw new IllegalStateException(e);
		}
	}

}
