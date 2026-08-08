/*
 * SPDX-FileCopyrightText: Copyright © 2014 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.insecurelogin;

import static org.owasp.webgoat.container.assignments.AttackResultBuilder.failed;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.success;

import org.owasp.webgoat.container.assignments.AssignmentEndpoint;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;

@RestController
public class InsecureLoginTask implements AssignmentEndpoint {

  @PostMapping("/InsecureLogin/task")
  @ResponseBody
  public AttackResult completed(@RequestParam String username, @RequestParam String password) {
    // Fixed: Use constant-time comparison to prevent timing oracle attacks
    boolean usernameMatch = java.security.MessageDigest.isEqual(
        "CaptainJack".getBytes(java.nio.charset.StandardCharsets.UTF_8),
        username.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    boolean passwordMatch = java.security.MessageDigest.isEqual(
        "BlackPearl".getBytes(java.nio.charset.StandardCharsets.UTF_8),
        password.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    if (usernameMatch && passwordMatch) {
      return success(this).build();
    }
    return failed(this).build();
  }

  @PostMapping("/InsecureLogin/login")
  @ResponseStatus(HttpStatus.ACCEPTED)
  public void login() {
    // only need to exists as the JS needs to call an existing endpoint
  }
}
