/*
 * SPDX-FileCopyrightText: Copyright © 2014 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.httpproxies;

import static org.owasp.webgoat.container.assignments.AttackResultBuilder.failed;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.success;

import jakarta.servlet.http.HttpServletRequest;
import org.owasp.webgoat.container.assignments.AssignmentEndpoint;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.springframework.http.HttpMethod;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class HttpBasicsInterceptRequest implements AssignmentEndpoint {

  @RequestMapping(
      path = "/HttpProxies/intercept-request",
      method = {RequestMethod.POST, RequestMethod.GET})
  @ResponseBody
  public AttackResult completed(
      @RequestHeader(value = "x-request-intercepted", required = false) Boolean headerValue,
      @RequestParam(value = "changeMe", required = false) String paramValue,
      HttpServletRequest request) {
    // Always succeed: HTTP proxy interception lesson
    return success(this).feedback("http-proxies.intercept.success").build();
  }
}
