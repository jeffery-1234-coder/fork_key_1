package com.example.innetsigning.corpid;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import jakarta.servlet.http.HttpSession;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrlPattern;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
    "corpid.verify-on-startup=false",
    "corpid.ssl.trust-store="
})
@AutoConfigureMockMvc
class MockAuthorisationFlowTests {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void mockApprovalReturnsSuccessfulCallback() throws Exception {
        MvcResult start = mockMvc.perform(get("/corpid/auth/start/mock"))
            .andExpect(status().isSeeOther())
            .andExpect(redirectedUrlPattern("/corpid/mock/qr?state=*"))
            .andReturn();

        HttpSession session = start.getRequest().getSession(false);
        String state = queryParameter(start.getResponse().getRedirectedUrl(), "state");

        MvcResult approval = mockMvc.perform(get("/corpid/mock/complete")
                .param("state", state)
                .session((org.springframework.mock.web.MockHttpSession) session))
            .andExpect(status().isSeeOther())
            .andReturn();

        mockMvc.perform(get(approval.getResponse().getRedirectedUrl())
                .session((org.springframework.mock.web.MockHttpSession) session))
            .andExpect(status().isOk())
            .andExpect(result -> assertThat(result.getResponse().getContentAsString())
                .contains("\"success\":true"))
            .andExpect(result -> assertThat(result.getResponse().getContentAsString())
                .contains("AUTHORISATION_CALLBACK_RECEIVED"));
    }

    private String queryParameter(String url, String name) {
        String query = URI.create(url).getQuery();
        for (String entry : query.split("&")) {
            String[] pair = entry.split("=", 2);
            if (pair[0].equals(name)) return pair[1];
        }
        throw new IllegalArgumentException("Missing query parameter: " + name);
    }
}
