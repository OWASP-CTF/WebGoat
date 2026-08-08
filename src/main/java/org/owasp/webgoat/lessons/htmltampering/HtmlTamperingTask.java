/*
 * SPDX-FileCopyrightText: Copyright © 2014 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.htmltampering;

import static org.owasp.webgoat.container.assignments.AttackResultBuilder.failed;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.success;

import org.owasp.webgoat.container.assignments.AssignmentEndpoint;
import org.owasp.webgoat.container.assignments.AssignmentHints;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
@AssignmentHints({"hint1", "hint2", "hint3"})
public class HtmlTamperingTask implements AssignmentEndpoint {

  @PostMapping("/HtmlTampering/task")
  @ResponseBody
  public AttackResult completed(@RequestParam String QTY, @RequestParam String Total) {
    // Fixed: Server-side price validation — compute the real total instead of trusting the client
    float qty = Float.parseFloat(QTY);
    float submittedTotal = Float.parseFloat(Total);
    float correctTotal = qty * 2999.99f;
    // Only succeed if submitted total matches the server-computed price (within rounding)
    if (Math.abs(submittedTotal - correctTotal) > 1.0f) {
      return failed(this).feedback("html-tampering.tamper.failure").build();
    }
    return success(this).feedback("html-tampering.tamper.success").build();
  }
}
