package org.cysecurity.cspf.jvl.controller;

import javax.servlet.*;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Collection;

public class SameSiteFilter implements Filter {
    @Override
    public void init(FilterConfig filterConfig) throws ServletException {}

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain) 
            throws IOException, ServletException {
        
        chain.doFilter(request, response);
        
        HttpServletResponse httpResponse = (HttpServletResponse) response;
        Collection<String> headers = httpResponse.getHeaders("Set-Cookie");
        
        boolean first = true;
        for (String header : headers) {
            if (header != null && !header.contains("SameSite")) {
                if (first) {
                    httpResponse.setHeader("Set-Cookie", header + "; SameSite=Lax");
                    first = false;
                } else {
                    httpResponse.addHeader("Set-Cookie", header + "; SameSite=Lax");
                }
            }
        }
    }

    @Override
    public void destroy() {}
}