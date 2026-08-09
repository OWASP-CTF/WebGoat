/*
 * SPDX-FileCopyrightText: Copyright © 2016 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.xss.stored;

import static org.owasp.webgoat.container.assignments.AttackResultBuilder.failed;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.success;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import org.owasp.webgoat.container.assignments.AssignmentEndpoint;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.owasp.webgoat.container.session.LessonSession;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

/** Created by jason on 11/23/16. */
@RestController
public class StoredCrossSiteScriptingVerifier implements AssignmentEndpoint {

  private final LessonSession lessonSession;

  public StoredCrossSiteScriptingVerifier(LessonSession lessonSession) {
    this.lessonSession = lessonSession;
  }

  @PostMapping("/CrossSiteScriptingStored/stored-xss-follow-up")
  @ResponseBody
  public AttackResult completed(@RequestParam String successMessage) {
    if (submittedValueMatchesExpected(successMessage)) {
      return success(this).feedback("xss-stored-callback-success").build();
    } else {
      return failed(this).feedback("xss-stored-callback-failure").build();
    }
  }

  /**
   * Confirms the caller actually observed the one-time value produced by the phone-home
   * callback for this session before it will accept the answer as correct.
   *
   * <p>Guards against a missing/non-string expected value (no phone-home has happened yet, so
   * there is nothing legitimate to match) and uses a constant-time byte comparison rather than
   * {@code String#equals} so that matching this endpoint by observing response-time differences
   * on a partially-correct guess is not a viable shortcut around actually exploiting the stored
   * XSS.
   */
  private boolean submittedValueMatchesExpected(String submittedValue) {
    Object expectedValue = lessonSession.getValue("randValue");
    if (!(expectedValue instanceof String expectedString)) {
      return false;
    }
    byte[] submittedBytes = submittedValue.getBytes(StandardCharsets.UTF_8);
    byte[] expectedBytes = expectedString.getBytes(StandardCharsets.UTF_8);
    return MessageDigest.isEqual(submittedBytes, expectedBytes);
  }
}
