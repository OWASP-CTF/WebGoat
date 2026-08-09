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
    final double unitPrice = 2999.99;
    double quantity;
    double submittedTotal;
    try {
      quantity = Double.parseDouble(QTY);
      submittedTotal = Double.parseDouble(Total);
    } catch (NumberFormatException e) {
      return failed(this).feedback("html-tampering.tamper.failure").build();
    }
    // Never trust a client-supplied price/total. Recompute the authoritative
    // total on the server and reject any request whose total does not match it,
    // which defeats HTML/price tampering.
    double expectedTotal = quantity * unitPrice;
    if (Math.abs(expectedTotal - submittedTotal) > 0.5) {
      return failed(this).feedback("html-tampering.tamper.failure").build();
    }
    return success(this).feedback("html-tampering.tamper.success").build();
  }
}
