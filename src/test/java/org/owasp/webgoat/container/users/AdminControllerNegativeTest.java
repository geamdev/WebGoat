/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.users;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.owasp.webgoat.container.WebGoat;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, classes = WebGoat.class)
@AutoConfigureMockMvc
@TestPropertySource(
    locations = {
      "classpath:/application-webgoat.properties",
      "classpath:/application-webgoat-test.properties"
    })
class AdminControllerNegativeTest {

  @Autowired private MockMvc mockMvc;

  @MockitoBean private ClientRegistrationRepository clientRegistrationRepository;

  @Test
  void resetPassword_withoutAuthentication_returnsUnauthorized() throws Exception {
    mockMvc
      .perform(
        post("/service/admin/users/testuser/reset-password")
          .header("X-Requested-With", "XMLHttpRequest"))
        .andExpect(status().isUnauthorized());
  }

  @Test
  @WithMockUser(username = "testuser", authorities = "WEBGOAT_USER")
  void resetPassword_withoutAdminAuthority_returnsForbidden() throws Exception {
    mockMvc
        .perform(post("/service/admin/users/testuser/reset-password"))
        .andExpect(status().isForbidden());
  }

  @Test
  @WithMockUser(username = "adminuser", authorities = "WEBGOAT_ADMIN")
  void resetPassword_withInvalidUsername_returnsBadRequest() throws Exception {
    mockMvc
        .perform(post("/service/admin/users/bad_name/reset-password"))
        .andExpect(status().isBadRequest());
  }

  @Test
  @WithMockUser(username = "adminuser", authorities = "WEBGOAT_ADMIN")
  void resetPassword_whenUserDoesNotExist_returnsNotFoundWithoutBody() throws Exception {
    mockMvc
        .perform(post("/service/admin/users/missing-user/reset-password"))
        .andExpect(status().isNotFound())
        .andExpect(content().string(""));
  }
}