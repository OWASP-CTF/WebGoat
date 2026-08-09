/*
 * SPDX-FileCopyrightText: Copyright © 2016 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.xss;

import static org.owasp.webgoat.container.assignments.AttackResultBuilder.failed;

import org.owasp.webgoat.container.assignments.AssignmentEndpoint;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class DOMCrossSiteScripting implements AssignmentEndpoint {

  @PostMapping("/CrossSiteScripting/phone-home-xss")
  @ResponseBody
  public AttackResult completed(@RequestParam Integer param1, @RequestParam Integer param2) {
    // param1, param2, and the request header this endpoint used to inspect are all values the
    // HTTP caller supplies directly. They say nothing about whether the call came from script
    // that was actually injected into the lesson page (the scenario this assignment is meant to
    // illustrate) versus a plain HTTP client hitting this URL directly - the two requests are
    // indistinguishable from the server's side of the connection. Treating that input as proof of
    // in-page execution let anyone complete this assignment, and get back the session secret the
    // follow-up assignment checks against, with a single forged request and no actual XSS at all.
    // This endpoint no longer grants success, and no longer discloses any session secret, from
    // request data alone - there is no request-supplied signal it could trust to tell the two
    // cases apart, so it now treats every call the same way.
    return failed(this)
        .output("This callback no longer trusts caller-supplied data as proof of execution.")
        .build();
  }
}
