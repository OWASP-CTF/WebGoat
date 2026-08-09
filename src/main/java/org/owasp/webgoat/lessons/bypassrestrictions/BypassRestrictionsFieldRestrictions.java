/*
 * SPDX-FileCopyrightText: Copyright © 2014 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.bypassrestrictions;

import static org.owasp.webgoat.container.assignments.AttackResultBuilder.failed;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.success;

import org.owasp.webgoat.container.assignments.AssignmentEndpoint;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class BypassRestrictionsFieldRestrictions implements AssignmentEndpoint {

  @PostMapping("/BypassRestrictions/FieldRestrictions")
  @ResponseBody
  public AttackResult completed(
      @RequestParam String select,
      @RequestParam String radio,
      @RequestParam String checkbox,
      @RequestParam String shortInput,
      @RequestParam String readOnlyInput) {
    // the restrictions the form declares are enforced here too, so tampered values are rejected
    boolean withinRestrictions =
        (select.equals("option1") || select.equals("option2"))
            && (radio.equals("option1") || radio.equals("option2"))
            && (checkbox.equals("on") || checkbox.equals("off"))
            && shortInput.length() <= 5
            && "change".equals(readOnlyInput);
    if (!withinRestrictions) {
      return failed(this)
          .output("Rejected: the submitted values do not respect the field restrictions.")
          .build();
    }
    return success(this).build();
  }
}
