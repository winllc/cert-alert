package com.winllc.certalert;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class CertAlertApplication {

    public static void main(String[] args) {
        // First, before any TLS connection reads the trust store's password.
        OutboundTrustStorePassword.apply();
        SpringApplication.run(CertAlertApplication.class, args);
    }
}
