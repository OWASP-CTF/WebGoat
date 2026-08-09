/*
 * SPDX-FileCopyrightText: Copyright © 2017 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.challenges.challenge7;

import java.security.SecureRandom;
import java.util.Random;

/**
 * @author nbaars
 * @since 8/17/17.
 */
public class PasswordResetLink {

  public String createPasswordReset(String username, String key) {
    // Every reset token, including one issued to an "admin" account, must come from an
    // unpredictable source. Previously an account named "admin" received a token seeded only
    // from the (public, guessable) length of the shared key, making that token reproducible by
    // anyone who knew the algorithm. There must be no special-cased, reproducible seed for any
    // username - key is retained in the signature for compatibility but no longer used to seed
    // randomness.
    Random random = new SecureRandom();
    return scramble(random, scramble(random, scramble(random, MD5.getHashString(username))));
  }

  public static String scramble(Random random, String inputString) {
    char[] a = inputString.toCharArray();
    for (int i = 0; i < a.length; i++) {
      int j = random.nextInt(a.length);
      char temp = a[i];
      a[i] = a[j];
      a[j] = temp;
    }
    return new String(a);
  }

  public static void main(String[] args) {
    if (args == null || args.length != 2) {
      System.out.println("Need a username and key");
      System.exit(1);
    }
    String username = args[0];
    String key = args[1];
    System.out.println("Generation password reset link for " + username);
    System.out.println(
        "Created password reset link: "
            + new PasswordResetLink().createPasswordReset(username, key));
  }
}
