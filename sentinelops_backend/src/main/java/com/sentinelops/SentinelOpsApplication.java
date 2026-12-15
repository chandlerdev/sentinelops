package com.sentinelops;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class SentinelOpsApplication {
    public static void main(String[] args) {
        // DNS64/NAT64 resolvers (common on some ISPs/corporate networks) synthesize an IPv6 address
        // for IPv4-only hosts; that synthetic address falls in ScopeValidator's blocked 64:ff9b::/96
        // range and wrongly rejects an otherwise-fine public IPv4 target. Forcing IPv4-only resolution
        // avoids picking up those synthetic AAAA records regardless of how the JVM is launched.
        System.setProperty("java.net.preferIPv4Stack", "true");
        SpringApplication.run(SentinelOpsApplication.class, args);
    }
}
