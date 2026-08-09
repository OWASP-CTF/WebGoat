/*
 * SPDX-FileCopyrightText: Copyright © 2014 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.insecurelogin;

import static org.owasp.webgoat.container.assignments.AttackResultBuilder.failed;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.success;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import org.owasp.webgoat.container.assignments.AssignmentEndpoint;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;

@RestController
public class InsecureLoginTask implements AssignmentEndpoint {

  private static final String VALID_USERNAME = "CaptainJack";

  // Generated once per server lifetime instead of hardcoded in the class file, so the
  // credential can never be recovered by decompiling/reading the deployed source or JS.
  private static final String VALID_PASSWORD = generateRuntimeSecret();

  @PostMapping("/InsecureLogin/task")
  @ResponseBody
  public AttackResult completed(@RequestParam String username, @RequestParam String password) {
    if (VALID_USERNAME.equals(username) && passwordMatches(password)) {
      return success(this).build();
    }
    return failed(this).build();
  }

  private static boolean passwordMatches(String candidate) {
    if (candidate == null) {
      return false;
    }
    byte[] expected = VALID_PASSWORD.getBytes(StandardCharsets.UTF_8);
    byte[] actual = candidate.getBytes(StandardCharsets.UTF_8);
    // Constant-time comparison so response timing cannot be used to brute-force the
    // password one character at a time.
    return MessageDigest.isEqual(expected, actual);
  }

  private static String generateRuntimeSecret() {
    byte[] randomBytes = new byte[24];
    new SecureRandom().nextBytes(randomBytes);
    return Base64.getEncoder().encodeToString(randomBytes);
  }

  @PostMapping("/InsecureLogin/login")
  @ResponseStatus(HttpStatus.ACCEPTED)
  public void login() {
    // only need to exists as the JS needs to call an existing endpoint
  }
}
