/*
 * SPDX-FileCopyrightText: Copyright © 2017 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.idor;

import static org.owasp.webgoat.container.assignments.AttackResultBuilder.failed;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.success;

import java.util.Arrays;
import java.util.Set;
import java.util.stream.Collectors;
import org.owasp.webgoat.container.assignments.AssignmentEndpoint;
import org.owasp.webgoat.container.assignments.AssignmentHints;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
@AssignmentHints({
  "idor.hints.idorDiffAttributes1",
  "idor.hints.idorDiffAttributes2",
  "idor.hints.idorDiffAttributes3"
})
public class IDORDiffAttributes implements AssignmentEndpoint {

  @PostMapping("/IDOR/diff-attributes")
  @ResponseBody
  public AttackResult completed(@RequestParam String attributes) {
    Set<String> answer =
        Arrays.stream(attributes.split(","))
            .map(attribute -> attribute.trim().toLowerCase())
            .filter(attribute -> !attribute.isEmpty())
            .collect(Collectors.toSet());
    if (answer.isEmpty()) {
      return failed(this).feedback("idor.diff.attributes.missing").build();
    }
    // the profile response hides both, so naming the id on its own is right as well
    if (answer.equals(Set.of("userid", "role")) || answer.equals(Set.of("userid"))) {
      return success(this).feedback("idor.diff.success").build();
    }
    return failed(this).feedback("idor.diff.failure").build();
  }
}
