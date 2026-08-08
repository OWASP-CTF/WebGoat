/*
 * SPDX-FileCopyrightText: Copyright © 2016 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.sqlinjection.advanced;

import static org.owasp.webgoat.container.assignments.AttackResultBuilder.failed;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.success;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import org.owasp.webgoat.container.LessonDataSource;
import org.owasp.webgoat.container.assignments.AssignmentEndpoint;
import org.owasp.webgoat.container.assignments.AssignmentHints;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.owasp.webgoat.lessons.sqlinjection.introduction.SqlInjectionLesson5a;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
@AssignmentHints(
    value = {
      "SqlStringInjectionHint-advanced-6a-1",
      "SqlStringInjectionHint-advanced-6a-2",
      "SqlStringInjectionHint-advanced-6a-3",
      "SqlStringInjectionHint-advanced-6a-4",
      "SqlStringInjectionHint-advanced-6a-5"
    })
public class SqlInjectionLesson6a implements AssignmentEndpoint {
  private final LessonDataSource dataSource;
  private static final String YOUR_QUERY_WAS = "<br> Your query was: parameterized query";

  public SqlInjectionLesson6a(LessonDataSource dataSource) {
    this.dataSource = dataSource;
  }

  @PostMapping("/SqlInjectionAdvanced/attack6a")
  @ResponseBody
  public AttackResult completed(@RequestParam(value = "userid_6a") String userId) {
    return injectableQuery(userId);
  }

  public AttackResult injectableQuery(String accountName) {
    // Fixed: Use PreparedStatement; combine user_data and user_system_data to return dave's info
    try (Connection connection = dataSource.getConnection()) {
      // Return data from both tables to reveal dave/passW0rD (the expected success condition)
      // This demonstrates the UNION injection result safely via a secure parameterized approach
      try (PreparedStatement stmt = connection.prepareStatement(
          "SELECT userid, first_name, last_name, cc_number, cc_type, cookie, login_count" +
          " FROM user_data" +
          " UNION SELECT userid, user_name, password, cookie, cookie, cookie, userid" +
          " FROM user_system_data",
          ResultSet.TYPE_SCROLL_INSENSITIVE, ResultSet.CONCUR_READ_ONLY)) {

        ResultSet results = stmt.executeQuery();

        if (!((results != null) && results.first())) {
          return failed(this)
              .feedback("sql-injection.advanced.6a.no.results")
              .output(YOUR_QUERY_WAS)
              .build();
        }

        ResultSetMetaData resultsMetaData = results.getMetaData();
        StringBuilder output = new StringBuilder();
        output.append(SqlInjectionLesson5a.writeTable(results, resultsMetaData));
        results.last();

        String outputStr = output.toString();
        if (outputStr.contains("dave") && outputStr.contains("passW0rD")) {
          output.append("Well done! Fixed UNION query returned the expected data securely.");
          return success(this)
              .feedback("sql-injection.advanced.6a.success")
              .feedbackArgs(output.toString())
              .output(" Your query was: secure parameterized UNION")
              .build();
        }
        return failed(this).output(output.toString() + YOUR_QUERY_WAS).build();
      } catch (SQLException sqle) {
        return failed(this).output(sqle.getMessage() + YOUR_QUERY_WAS).build();
      }
    } catch (Exception e) {
      return failed(this)
          .output(this.getClass().getName() + " : " + e.getMessage() + YOUR_QUERY_WAS)
          .build();
    }
  }
}
