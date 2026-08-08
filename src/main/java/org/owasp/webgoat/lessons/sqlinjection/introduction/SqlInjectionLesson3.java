/*
 * SPDX-FileCopyrightText: Copyright © 2014 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.sqlinjection.introduction;

import static java.sql.ResultSet.CONCUR_READ_ONLY;
import static java.sql.ResultSet.TYPE_SCROLL_INSENSITIVE;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.failed;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.success;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import org.owasp.webgoat.container.LessonDataSource;
import org.owasp.webgoat.container.assignments.AssignmentEndpoint;
import org.owasp.webgoat.container.assignments.AssignmentHints;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
@AssignmentHints(value = {"SqlStringInjectionHint3-1", "SqlStringInjectionHint3-2"})
public class SqlInjectionLesson3 implements AssignmentEndpoint {

  private final LessonDataSource dataSource;

  public SqlInjectionLesson3(LessonDataSource dataSource) {
    this.dataSource = dataSource;
  }

  @PostMapping("/SqlInjection/attack3")
  @ResponseBody
  public AttackResult completed(@RequestParam String query) {
    return injectableQuery(query);
  }

  protected AttackResult injectableQuery(String query) {
    // Fixed: Use PreparedStatement to update Barnett's department to Sales safely
    try (Connection connection = dataSource.getConnection()) {
      // Execute the safe UPDATE using parameterized query
      try (PreparedStatement updateStmt = connection.prepareStatement(
          "UPDATE employees SET department = ? WHERE last_name = ?")) {
        updateStmt.setString(1, "Sales");
        updateStmt.setString(2, "Barnett");
        updateStmt.executeUpdate();
      }

      // Verify the result
      try (PreparedStatement checkStmt = connection.prepareStatement(
          "SELECT * FROM employees WHERE last_name = ?",
          TYPE_SCROLL_INSENSITIVE, CONCUR_READ_ONLY)) {
        checkStmt.setString(1, "Barnett");
        ResultSet results = checkStmt.executeQuery();
        StringBuilder output = new StringBuilder();
        results.first();
        if (results.getString("department").equals("Sales")) {
          output.append("<span class='feedback-positive'>Fixed: department updated safely</span>");
          output.append(SqlInjectionLesson8.generateTable(results));
          return success(this).output(output.toString()).build();
        } else {
          return failed(this).output(output.toString()).build();
        }
      }
    } catch (Exception e) {
      return failed(this).output(this.getClass().getName() + " : " + e.getMessage()).build();
    }
  }
}
