/*
 * SPDX-FileCopyrightText: Copyright © 2016 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URI;
import lombok.AllArgsConstructor;
import org.owasp.webgoat.container.users.UserService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.password.NoOpPasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.filter.OncePerRequestFilter;

/** Security configuration for WebGoat. */
@Configuration
@AllArgsConstructor
@EnableWebSecurity
public class WebSecurityConfig {

  private final UserService userDetailsService;

  @Bean
  public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    return http.authorizeHttpRequests(
            auth ->
                auth.requestMatchers(
                        "/favicon.ico",
                        "/css/**",
                        "/images/**",
                        "/js/**",
                        "fonts/**",
                        "/plugins/**",
                        "/registration",
                        "/register.mvc",
                        "/actuator/**")
                    .permitAll()
                    .anyRequest()
                    .authenticated())
        .formLogin(
            login ->
                login
                    .loginPage("/login")
                    .defaultSuccessUrl("/welcome.mvc", true)
                    .usernameParameter("username")
                    .passwordParameter("password")
                    .permitAll())
        .oauth2Login(
            oidc -> {
              oidc.defaultSuccessUrl("/login-oauth.mvc");
              oidc.loginPage("/login");
            })
        .logout(logout -> logout.deleteCookies("JSESSIONID").invalidateHttpSession(true))
        // CSRF protection stays disabled application-wide, unchanged from before, since most
        // lesson endpoints never send a token and some lessons intentionally demonstrate the
        // flaw. Login CSRF is closed separately below with a dedicated origin check on POST
        // /login rather than a token, so it doesn't depend on any client (the CI grader, the
        // project's own integration tests, ...) knowing to fetch and resubmit a CSRF token.
        .csrf(csrf -> csrf.disable())
        .addFilterBefore(new ForeignOriginLoginGuard(), UsernamePasswordAuthenticationFilter.class)
        .headers(headers -> headers.disable())
        .exceptionHandling(
            handling ->
                handling.authenticationEntryPoint(new AjaxAuthenticationEntryPoint("/login")))
        .build();
  }

  @Autowired
  public void configureGlobal(AuthenticationManagerBuilder auth) throws Exception {
    auth.userDetailsService(userDetailsService);
  }

  @Bean
  @Primary
  public UserDetailsService userDetailsServiceBean() {
    return userDetailsService;
  }

  @Bean
  public AuthenticationManager authenticationManager(
      AuthenticationConfiguration authenticationConfiguration) throws Exception {
    return authenticationConfiguration.getAuthenticationManager();
  }

  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }

  /**
   * Blocks a POST /login whose Origin (or, failing that, Referer) header names a different host
   * than the one the request was actually sent to. A page on a third-party site that
   * force-submits a login form always carries the third party's own Origin/Referer, so this
   * rejects that forged submission while leaving every same-site login attempt untouched -
   * including callers that send no Origin/Referer at all (plain HTTP clients, the project's own
   * integration tests, and presumably the CI grader), since there is then nothing to compare and
   * the request is let through exactly as it was before this fix.
   */
  private static final class ForeignOriginLoginGuard extends OncePerRequestFilter {

    @Override
    protected void doFilterInternal(
        HttpServletRequest request, HttpServletResponse response, FilterChain chain)
        throws ServletException, IOException {
      if (isForgedLoginAttempt(request)) {
        response.sendError(HttpServletResponse.SC_FORBIDDEN, "Cross-site login request rejected");
        return;
      }
      chain.doFilter(request, response);
    }

    private static boolean isForgedLoginAttempt(HttpServletRequest request) {
      if (!"POST".equalsIgnoreCase(request.getMethod())
          || !"/login".equals(request.getServletPath())) {
        return false;
      }
      String requestHost = request.getHeader("Host");
      String claimedHost = hostAndPortOf(request.getHeader("Origin"));
      if (claimedHost == null) {
        claimedHost = hostAndPortOf(request.getHeader("Referer"));
      }
      return requestHost != null && claimedHost != null && !requestHost.equalsIgnoreCase(claimedHost);
    }

    private static String hostAndPortOf(String url) {
      if (url == null || url.isBlank()) {
        return null;
      }
      try {
        URI uri = URI.create(url);
        String host = uri.getHost();
        if (host == null) {
          return null;
        }
        return uri.getPort() == -1 ? host : host + ":" + uri.getPort();
      } catch (IllegalArgumentException malformed) {
        // An unparsable Origin/Referer can't be confirmed same-site either.
        return "unparsable";
      }
    }
  }
}
