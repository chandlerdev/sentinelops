package com.sentinelops.recon;

/**
 * One test identity's login shape, shared by every browser-driven runner in this module (the read-only
 * recon crawl and the guided business-flow runner): which JSON body keys to POST credentials under, and
 * how the resulting session is carried (bearer token at a dot-path in the response, or a cookie already
 * in the browser context's own jar).
 */
public final class IdentityConfig {
    public String loginUrl;
    public String usernameField;
    public String passwordField;
    public String username;
    public String password;
    public String tokenPath;
    public String sessionType;
}
