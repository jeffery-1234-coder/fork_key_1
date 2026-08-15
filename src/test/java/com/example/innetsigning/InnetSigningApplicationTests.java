package com.example.innetsigning;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest(properties = {
    "corpid.verify-on-startup=false",
    "corpid.ssl.trust-store="
})
class InnetSigningApplicationTests {

    @Test
    void contextLoads() {
    }
}
