package org.cysecurity.cspf.jvl.controller;

import java.security.SecureRandom;
import java.util.Base64;
import javax.servlet.http.HttpSession;

public class CSRFTokenUtil {
    public static String generateToken(HttpSession session) {
        String token = (String) session.getAttribute("CSRF_TOKEN");
        if (token == null) {
            byte[] buffer = new byte[32];
            new SecureRandom().nextBytes(buffer);
            token = Base64.getEncoder().encodeToString(buffer);
            session.setAttribute("CSRF_TOKEN", token);
        }
        return token;
    }

    public static boolean isValid(HttpSession session, String requestToken) {
        String sessionToken = (String) session.getAttribute("CSRF_TOKEN");
        return sessionToken != null && sessionToken.equals(requestToken);
    }
}