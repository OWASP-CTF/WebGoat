/*
 * SPDX-FileCopyrightText: Copyright © 2017 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.idor;

import static org.owasp.webgoat.container.assignments.AttackResultBuilder.failed;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.success;

import org.owasp.webgoat.container.assignments.AssignmentEndpoint;
import org.owasp.webgoat.container.assignments.AssignmentHints;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.owasp.webgoat.container.session.LessonSession;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
@AssignmentHints({
  "idor.hints.ownProfileAltUrl1",
  "idor.hints.ownProfileAltUrl2",
  "idor.hints.ownProfileAltUrl3"
})
public class IDORViewOwnProfileAltUrl implements AssignmentEndpoint {
  private final LessonSession userSessionData;

  public IDORViewOwnProfileAltUrl(LessonSession userSessionData) {
    this.userSessionData = userSessionData;
  }

  @PostMapping("/IDOR/profile/alt-path")
  @ResponseBody
  public AttackResult completed(@RequestParam String url) {
    try {
      Object authenticatedAs = userSessionData.getValue("idor-authenticated-as");
      if (authenticatedAs != null && authenticatedAs.equals("tom")) {
        // going to use session auth to view this one
        String authUserId = (String) userSessionData.getValue("idor-authenticated-user-id");
        // don't care about http://localhost:8080 ... just want WebGoat/
        String[] urlParts = url.split("/");
        // the hint asks for .../profile/{yourId}, the route without an id is accepted too. The
        // profile served is always the one the session owns, so the id is not an authorization
        // decision either way.
        boolean routesToOwnProfile =
            (urlParts.length == 3 || urlParts.length == 4)
                && urlParts[0].equals("WebGoat")
                && urlParts[1].equals("IDOR")
                && (urlParts[2].equals("profile") || urlParts[2].equals("own"))
                && (urlParts.length == 3 || urlParts[3].equals(authUserId));
        if (routesToOwnProfile) {
          UserProfile userProfile = new UserProfile(authUserId);
          return success(this)
              .feedback("idor.view.own.profile.success")
              .output(userProfile.profileToMap().toString())
              .build();
        } else {
          return failed(this).feedback("idor.view.own.profile.failure1").build();
        }

      } else {
        return failed(this).feedback("idor.view.own.profile.failure2").build();
      }
    } catch (Exception ex) {
      return failed(this).output("an error occurred with your request").build();
    }
  }
}
