/*
 * SPDX-FileCopyrightText: Copyright © 2014 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.bypassrestrictions;

import static org.owasp.webgoat.container.assignments.AttackResultBuilder.failed;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.success;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import org.owasp.webgoat.container.assignments.AssignmentEndpoint;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class BypassRestrictionsFieldRestrictions implements AssignmentEndpoint {

  // The rendered widgets (select/radio/checkbox/maxlength/readonly) can only ever produce one of
  // these values in a normal browser. Anything else reaching the server proves the client-side
  // restriction was tampered with, so it must be rejected here instead of being rewarded.
  private static final Set<String> TWO_OPTION_VALUES =
      new HashSet<>(Arrays.asList("option1", "option2"));
  private static final Set<String> CHECKBOX_VALUES = new HashSet<>(Arrays.asList("on", "off"));
  private static final int SHORT_INPUT_LIMIT = 5;
  private static final String READ_ONLY_DEFAULT = "change";

  @PostMapping("/BypassRestrictions/FieldRestrictions")
  @ResponseBody
  public AttackResult completed(
      @RequestParam String select,
      @RequestParam String radio,
      @RequestParam String checkbox,
      @RequestParam String shortInput,
      @RequestParam String readOnlyInput) {
    boolean tamperedWithForm =
        !TWO_OPTION_VALUES.contains(select)
            || !TWO_OPTION_VALUES.contains(radio)
            || !CHECKBOX_VALUES.contains(checkbox)
            || shortInput == null
            || shortInput.length() > SHORT_INPUT_LIMIT
            || !READ_ONLY_DEFAULT.equals(readOnlyInput);

    if (tamperedWithForm) {
      return failed(this).build();
    }

    // Every value matches exactly what the rendered form itself could have submitted, so there
    // is nothing here that a legitimate, unmodified request could not already produce; this is
    // a genuine, unbypassed submission.
    return success(this).build();
  }
}
