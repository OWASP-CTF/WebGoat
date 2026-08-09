/*
 * SPDX-FileCopyrightText: Copyright © 2021 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.spoofcookie.encoders;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.apache.commons.lang3.RandomStringUtils;
import org.springframework.security.crypto.codec.Hex;

/***
 *
 * @author Angel Olle Blazquez
 *
 */

public class EncDec {

  // PoC: weak encoding method

  private static final String SALT = RandomStringUtils.randomAlphabetic(10);

  // Server-side secret used to authenticate (sign) issued cookies. It is never sent to the client,
  // so a client cannot forge a valid signature for a cookie it did not receive from the server.
  private static final byte[] HMAC_KEY =
      RandomStringUtils.randomAlphabetic(32).getBytes(StandardCharsets.UTF_8);
  private static final String HMAC_ALGORITHM = "HmacSHA256";
  // HmacSHA256 produces 32 bytes, hex-encoded as a fixed-length 64 character string.
  private static final int SIGNATURE_LENGTH = 64;

  private EncDec() {}

  public static String encode(final String value) {
    if (value == null) {
      return null;
    }

    String encoded = value.toLowerCase() + SALT;
    encoded = revert(encoded);
    encoded = hexEncode(encoded);
    String payload = base64Encode(encoded);
    // Bind an unforgeable signature to the payload so tampered/forged cookies are rejected.
    return payload + sign(payload);
  }

  public static String decode(final String encodedValue) throws IllegalArgumentException {
    if (encodedValue == null) {
      return null;
    }

    if (encodedValue.length() <= SIGNATURE_LENGTH) {
      throw new IllegalArgumentException("Invalid cookie");
    }
    String payload = encodedValue.substring(0, encodedValue.length() - SIGNATURE_LENGTH);
    String signature = encodedValue.substring(encodedValue.length() - SIGNATURE_LENGTH);
    if (!sign(payload).equals(signature)) {
      throw new IllegalArgumentException("Invalid cookie signature");
    }

    String decoded = base64Decode(payload);
    decoded = hexDecode(decoded);
    decoded = revert(decoded);
    return decoded.substring(0, decoded.length() - SALT.length());
  }

  private static String sign(final String value) {
    try {
      Mac mac = Mac.getInstance(HMAC_ALGORITHM);
      mac.init(new SecretKeySpec(HMAC_KEY, HMAC_ALGORITHM));
      byte[] raw = mac.doFinal(value.getBytes(StandardCharsets.UTF_8));
      return new String(Hex.encode(raw));
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("Unable to sign cookie", e);
    }
  }

  private static String revert(final String value) {
    return new StringBuilder(value).reverse().toString();
  }

  private static String hexEncode(final String value) {
    char[] encoded = Hex.encode(value.getBytes(StandardCharsets.UTF_8));
    return new String(encoded);
  }

  private static String hexDecode(final String value) {
    byte[] decoded = Hex.decode(value);
    return new String(decoded);
  }

  private static String base64Encode(final String value) {
    return Base64.getEncoder().encodeToString(value.getBytes());
  }

  private static String base64Decode(final String value) {
    byte[] decoded = Base64.getDecoder().decode(value.getBytes());
    return new String(decoded);
  }
}
