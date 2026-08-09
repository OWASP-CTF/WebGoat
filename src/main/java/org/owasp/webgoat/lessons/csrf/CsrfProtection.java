/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.csrf;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Stand-alone anti-CSRF check for the real WebGoat login form, independent of Spring Security's
 * own (globally disabled, for the sake of the other lesson endpoints) CSRF support.
 *
 * <p>{@code login.html} loads {@code csrf-token.js}, which fetches a fresh token from {@link
 * CSRFTokenController} and stuffs it into a hidden field before the form can be submitted. This
 * filter then requires that same value to come back on the POST. A same-origin submission always
 * carries it because the browser executed WebGoat's own script first; a forged submission fired
 * from another page never does, because that page can trigger the request but - blocked by the
 * same-origin policy - can't read the token back to replay it. The submission is rejected before
 * Spring Security's authentication filter ever sees it, so a wrong/missing token never gets a
 * chance to authenticate anyone.
 */
public class CsrfProtection extends OncePerRequestFilter {

  static final String PARAMETER_NAME = "csrf_token";

  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    if (isLoginPost(request) && !suppliesValidToken(request)) {
      response.sendError(HttpServletResponse.SC_FORBIDDEN, "Missing or invalid CSRF token");
      return;
    }
    chain.doFilter(request, response);
  }

  private static boolean isLoginPost(HttpServletRequest request) {
    return "POST".equalsIgnoreCase(request.getMethod()) && "/login".equals(request.getServletPath());
  }

  private static boolean suppliesValidToken(HttpServletRequest request) {
    HttpSession session = request.getSession(false);
    if (session == null) {
      return false;
    }
    Object expected = session.getAttribute(CSRFTokenController.SESSION_ATTRIBUTE);
    return expected instanceof String expectedToken
        && !expectedToken.isBlank()
        && expectedToken.equals(request.getParameter(PARAMETER_NAME));
  }
}
