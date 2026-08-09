/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.csrf;

import jakarta.servlet.http.HttpServletRequest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

/**
 * Issues a random, per-session token that {@link CsrfProtection} later requires on the login
 * form's POST. The endpoint itself needs no authentication (a visitor hits it before they're
 * logged in, while looking at the login page), and it hands the value back bound to whatever
 * HTTP session the caller already has - a page on another origin can trigger a request here but,
 * blocked by the same-origin policy, can never read the response body back into its own script,
 * so it never learns the token it would need to submit.
 */
@RestController
public class CSRFTokenController {

  static final String SESSION_ATTRIBUTE = "webgoat.csrf.loginToken";

  private static final SecureRandom RANDOM = new SecureRandom();

  @GetMapping(path = "/csrf/token", produces = "application/json")
  @ResponseBody
  public Map<String, String> issueLoginToken(HttpServletRequest request) {
    byte[] raw = new byte[32];
    RANDOM.nextBytes(raw);
    String token = Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
    request.getSession(true).setAttribute(SESSION_ATTRIBUTE, token);
    return Map.of("token", token);
  }
}
