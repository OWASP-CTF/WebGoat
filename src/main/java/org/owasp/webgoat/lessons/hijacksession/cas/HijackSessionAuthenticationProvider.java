/*
 * SPDX-FileCopyrightText: Copyright © 2021 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.hijacksession.cas;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedList;
import java.util.Map;
import java.util.Queue;
import java.util.function.DoublePredicate;
import java.util.function.Supplier;
import org.apache.commons.lang3.StringUtils;
import org.springframework.stereotype.Component;
import org.springframework.web.context.annotation.ApplicationScope;

/**
 * @author Angel Olle Blazquez
 */

@ApplicationScope
@Component
public class HijackSessionAuthenticationProvider implements AuthenticationProvider<Authentication> {

  private Queue<String> sessions = new LinkedList<>();
  private Map<String, String> owners = new HashMap<>();
  protected static final int MAX_SESSIONS = 50;

  private static final SecureRandom RANDOM = new SecureRandom();
  private static final int SESSION_ID_BYTES = 32;

  private static final DoublePredicate PROBABILITY_DOUBLE_PREDICATE = pr -> pr < 0.75;
  // no counter and no clock reading, so one observed identifier says nothing about the next
  private static final Supplier<String> GENERATE_SESSION_ID =
      () -> {
        byte[] value = new byte[SESSION_ID_BYTES];
        RANDOM.nextBytes(value);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
      };
  public static final Supplier<Authentication> AUTHENTICATION_SUPPLIER =
      () -> Authentication.builder().id(GENERATE_SESSION_ID.get()).build();

  @Override
  public Authentication authenticate(Authentication authentication) {
    if (authentication == null) {
      return AUTHENTICATION_SUPPLIER.get();
    }

    // an identifier stands for the account it was issued to, so presenting it under another
    // name proves nothing
    if (StringUtils.isNotEmpty(authentication.getId())
        && owners.getOrDefault(authentication.getId(), "").equals(authentication.getName())) {
      authentication.setAuthenticated(true);
      return authentication;
    }

    if (StringUtils.isEmpty(authentication.getId())) {
      authentication.setId(GENERATE_SESSION_ID.get());
    }

    authorizedUserAutoLogin();

    return authentication;
  }

  protected void authorizedUserAutoLogin() {
    if (!PROBABILITY_DOUBLE_PREDICATE.test(RANDOM.nextDouble())) {
      Authentication authentication = AUTHENTICATION_SUPPLIER.get();
      authentication.setAuthenticated(true);
      addSession(authentication.getId(), GENERATE_SESSION_ID.get());
    }
  }

  protected boolean addSession(String sessionId) {
    return addSession(sessionId, null);
  }

  private boolean addSession(String sessionId, String owner) {
    if (sessions.size() >= MAX_SESSIONS) {
      owners.remove(sessions.remove());
    }
    if (owner != null) {
      owners.put(sessionId, owner);
    }
    return sessions.add(sessionId);
  }

  protected int getSessionsSize() {
    return sessions.size();
  }
}
