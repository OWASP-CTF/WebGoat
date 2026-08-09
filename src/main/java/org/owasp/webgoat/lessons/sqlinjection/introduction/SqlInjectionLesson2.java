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
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import org.owasp.webgoat.container.LessonDataSource;
import org.owasp.webgoat.container.assignments.AssignmentEndpoint;
import org.owasp.webgoat.container.assignments.AssignmentHints;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
@AssignmentHints(
    value = {
      "SqlStringInjectionHint2-1",
      "SqlStringInjectionHint2-2",
      "SqlStringInjectionHint2-3",
      "SqlStringInjectionHint2-4"
    })
public class SqlInjectionLesson2 implements AssignmentEndpoint {

  private final LessonDataSource dataSource;

  public SqlInjectionLesson2(LessonDataSource dataSource) {
    this.dataSource = dataSource;
  }

  @PostMapping("/SqlInjection/attack2")
  @ResponseBody
  public AttackResult completed(@RequestParam String query) {
    return injectableQuery(query);
  }

  protected AttackResult injectableQuery(String query) {
    if (!LessonQueryGuard.isSelectOfEmployees(query)) {
      return failed(this).output("Only a single SELECT on the employees table is accepted here.").build();
    }

    try (Connection connection = dataSource.getConnection()) {
      // a student-supplied statement runs on a read-only session, so it can never modify
      // data, schema or permissions
      connection.setReadOnly(true);
      try (Statement statement =
          connection.createStatement(TYPE_SCROLL_INSENSITIVE, CONCUR_READ_ONLY)) {
        ResultSet results = statement.executeQuery(query);
        if (results.first() && "Marketing".equals(departmentOf(results))) {
          return success(this)
              .feedback("sql-injection.2.success")
              .output(SqlInjectionLesson8.generateTable(results))
              .build();
        }
        return failed(this).feedback("sql-injection.2.failed").build();
      }
    } catch (SQLException e) {
      return failed(this).feedback("sql-injection.2.failed").output(e.getMessage()).build();
    }
  }

  private String departmentOf(ResultSet results) {
    try {
      return results.getString("department");
    } catch (SQLException notSelected) {
      return null;
    }
  }
}
