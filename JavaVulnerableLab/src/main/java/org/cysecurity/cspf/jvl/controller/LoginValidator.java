package org.cysecurity.cspf.jvl.controller;

import java.io.IOException;
import java.sql.Connection;
import java.sql.PreparedStatement; // Adicionado
import java.sql.ResultSet;
import javax.servlet.ServletException;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import org.cysecurity.cspf.jvl.model.DBConnect;
import org.cysecurity.cspf.jvl.controller.CSRFTokenUtil;

public class LoginValidator extends HttpServlet {

    private static final long serialVersionUID = 1L;

    protected void processRequest(HttpServletRequest request,
            HttpServletResponse response) throws ServletException, IOException {

        // 1. CORREÇÃO ANTI-CSRF: Validação do token
        String csrfToken = request.getParameter("csrf_token");
        if (!org.cysecurity.cspf.jvl.controller.CSRFTokenUtil.isValid(request.getSession(), csrfToken)) {
            response.sendRedirect("ForwardMe?location=/login.jsp&err=Ataque CSRF detetado!");
            return;
        }

        String user = request.getParameter("username").trim();
        String pass = request.getParameter("password").trim();
        
        try {
            Connection con = new DBConnect().connect(
                getServletContext().getRealPath("/WEB-INF/config.properties"));
            
            if (con != null && !con.isClosed()) {
                // 2. CORREÇÃO ANTI-SQLi: Prepared Statement
                String query = "SELECT * FROM users WHERE username = ? AND password = ?";
                PreparedStatement pstmt = con.prepareStatement(query);
                pstmt.setString(1, user);
                pstmt.setString(2, pass);
                
                ResultSet rs = pstmt.executeQuery();

                if (rs != null && rs.next()) {
                    HttpSession session = request.getSession();
                    session.setAttribute("isLoggedIn", "1");
                    session.setAttribute("userid", rs.getString("id"));
                    session.setAttribute("user", rs.getString("username"));
                    session.setAttribute("avatar", rs.getString("avatar"));
                    
                    String privilege = rs.getString("privilege") != null ? rs.getString("privilege") : "user";
                    session.setAttribute("privilege", privilege);
                    
                    // 3. HARDENING DE COOKIES: Implementação de HttpOnly e SameSite=Lax
                    // Em vez de addCookie(), usamos addHeader para suporte total a SameSite
                    String contextPath = request.getContextPath().equals("") ? "/" : request.getContextPath();
                    
                    // Cookie de Privilégio
                    String privHeader = String.format("privilege=%s; Path=%s; HttpOnly; SameSite=Lax", 
                                        privilege, contextPath);
                    response.addHeader("Set-Cookie", privHeader);

                    if (request.getParameter("RememberMe") != null) {
                        // Cookie de Username
                        String userHeader = String.format("username=%s; Path=%s; HttpOnly; SameSite=Lax", 
                                            user, contextPath);
                        response.addHeader("Set-Cookie", userHeader);
                    }
                    
                    response.sendRedirect(response.encodeURL("ForwardMe?location=/index.jsp"));
                } else {
                    response.sendRedirect("ForwardMe?location=/login.jsp&err=Invalid Username or Password");
                }
            }
        } catch (Exception ex) {
            response.sendRedirect("login.jsp?err=something went wrong");
        }
    }

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        processRequest(request, response);
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        processRequest(request, response);
    }
}