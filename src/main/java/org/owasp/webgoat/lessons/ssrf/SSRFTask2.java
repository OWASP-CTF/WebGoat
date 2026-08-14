/*
 * SPDX-FileCopyrightText: Copyright © 2014 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.ssrf;

import static org.owasp.webgoat.container.assignments.AttackResultBuilder.failed;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.success;

import java.util.Set;
import org.owasp.webgoat.container.assignments.AssignmentEndpoint;
import org.owasp.webgoat.container.assignments.AssignmentHints;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
@AssignmentHints({"ssrf.hint3"})
public class SSRFTask2 implements AssignmentEndpoint {

  private static final Set<String> ALLOWED_URLS = Set.of("images/tom.png", "images/jerry.png");

  @PostMapping("/SSRF/task2")
  @ResponseBody
  public AttackResult completed(@RequestParam String url) {
    return furBall(url);
  }

  protected AttackResult furBall(String url) {
    // Allowlist only relative image paths; never open arbitrary remote URLs.
    if (url == null || !ALLOWED_URLS.contains(url)) {
      var html = "<img class=\"image\" alt=\"image post\" src=\"images/cat.jpg\">";
      return getFailedResult(html);
    }
    if (url.equals("images/jerry.png")) {
      String html =
          "<img class=\"image\" alt=\"Jerry\" src=\"images/jerry.png\" width=\"25%\""
              + " height=\"25%\">";
      return success(this).feedback("ssrf.success").output(html).build();
    }
    String html =
        "<img class=\"image\" alt=\"Tom\" src=\"images/tom.png\" width=\"25%\""
            + " height=\"25%\">";
    return failed(this).feedback("ssrf.tom").output(html).build();
  }

  private AttackResult getFailedResult(String errorMsg) {
    return failed(this).feedback("ssrf.failure").output(errorMsg).build();
  }
}
