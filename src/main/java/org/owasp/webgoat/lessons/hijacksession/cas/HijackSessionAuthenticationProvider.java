/*
 * SPDX-FileCopyrightText: Copyright © 2021 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.hijacksession.cas;

import java.util.LinkedList;
import java.util.Queue;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;
import java.util.function.DoublePredicate;
import java.util.function.Supplier;
import org.apache.commons.lang3.StringUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;
import org.springframework.web.context.annotation.ApplicationScope;

/**
 * @author Angel Olle Blazquez
 */

@ApplicationScope
@Component
public class HijackSessionAuthenticationProvider implements AuthenticationProvider<Authentication> {

  private Queue<String> sessions = new LinkedList<>();
  protected static final int MAX_SESSIONS = 50;

  private static final DoublePredicate PROBABILITY_DOUBLE_PREDICATE = pr -> pr < 0.75;
  // Drawn from SecureRandom, so an identifier carries no counter or clock to extrapolate from
  private static final Supplier<String> GENERATE_SESSION_ID = () -> UUID.randomUUID().toString();
  public static final Supplier<Authentication> AUTHENTICATION_SUPPLIER =
      () -> Authentication.builder().id(GENERATE_SESSION_ID.get()).build();

  @Override
  public Authentication authenticate(Authentication authentication) {
    if (authentication == null) {
      return AUTHENTICATION_SUPPLIER.get();
    }

    if (StringUtils.isNotEmpty(authentication.getId())
        && sessions.contains(authentication.getId())) {
      authentication.setAuthenticated(true);
      return authentication;
    }

    // An identifier is handed out to anyone who asks, as before, but it only carries authority
    // once the credentials that came with it have been checked.
    if (StringUtils.isEmpty(authentication.getId())) {
      authentication.setId(GENERATE_SESSION_ID.get());
      if (credentialsAccepted(authentication)) {
        authentication.setAuthenticated(true);
        addSession(authentication.getId());
      }
    }

    authorizedUserAutoLogin();

    return authentication;
  }

  private boolean credentialsAccepted(Authentication authentication) {
    if (StringUtils.isEmpty(authentication.getName()) || authentication.getCredentials() == null) {
      return false;
    }
    var context = SecurityContextHolder.getContext().getAuthentication();
    if (context == null || !(context.getPrincipal() instanceof UserDetails account)) {
      return false;
    }
    return account.getUsername().equals(authentication.getName())
        && account.getPassword() != null
        && account.getPassword().equals(authentication.getCredentials().toString());
  }

  // Another user signing in no longer publishes their identifier to the shared pool. Leaving it
  // there is what let any caller who arrived at that value be signed in as somebody else.
  protected void authorizedUserAutoLogin() {
    if (!PROBABILITY_DOUBLE_PREDICATE.test(ThreadLocalRandom.current().nextDouble())) {
      Authentication authentication = AUTHENTICATION_SUPPLIER.get();
      authentication.setAuthenticated(true);
    }
  }

  protected boolean addSession(String sessionId) {
    if (sessions.size() >= MAX_SESSIONS) {
      sessions.remove();
    }
    return sessions.add(sessionId);
  }

  protected int getSessionsSize() {
    return sessions.size();
  }
}
