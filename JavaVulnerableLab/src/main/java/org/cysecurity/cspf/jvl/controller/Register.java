package org.cysecurity.cspf.jvl.controller;

import java.io.IOException;
import java.sql.Connection;
import java.sql.PreparedStatement; // Importado para PreparedStatement
import java.sql.SQLException;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.cysecurity.cspf.jvl.model.DBConnect;
import org.cysecurity.cspf.jvl.controller.CSRFTokenUtil; // Import do utilitário

public class Register extends HttpServlet {

  private static final long serialVersionUID = 1L;

  protected void processRequest(HttpServletRequest request,
      HttpServletResponse response) throws ServletException, IOException {
    
    // 1. VALIDAÇÃO ANTI-CSRF
    String csrfToken = request.getParameter("csrf_token");
    if (!CSRFTokenUtil.isValid(request.getSession(), csrfToken)) {
        response.sendRedirect("Register.jsp?err=Ataque CSRF detetado!");
        return;
    }

    response.setContentType("text/html;charset=UTF-8");
    try {
      Connection con = new DBConnect().connect(
          getServletContext().getRealPath("/WEB-INF/config.properties"));
      
      String user = request.getParameter("username");
      String pass = request.getParameter("password");
      String email = request.getParameter("email");
      String about = request.getParameter("About");
      String secret = request.getParameter("secret");
      
      if (secret == null || secret.equals("")) {
        secret = "nosecret";
      }

      if (con != null && !con.isClosed()) {
        // 2. CORREÇÃO SQLi: Utilização de Prepared Statements para inserção de utilizador
        String userQuery = "INSERT into users(username, password, email, About, avatar, privilege, secretquestion, secret) values (?, ?, ?, ?, 'default.jpg', 'user', 1, ?)";
        PreparedStatement pstmtUser = con.prepareStatement(userQuery);
        pstmtUser.setString(1, user);
        pstmtUser.setString(2, pass);
        pstmtUser.setString(3, email);
        pstmtUser.setString(4, about);
        pstmtUser.setString(5, secret);
        pstmtUser.executeUpdate();

        // 3. CORREÇÃO SQLi: Utilização de Prepared Statements para mensagem de boas-vindas
        String msgQuery = "INSERT into UserMessages(recipient, sender, subject, msg) values (?, 'admin', 'Hi', 'Hi<br/> This is admin of this page. <br/> Welcome to Our Forum')";
        PreparedStatement pstmtMsg = con.prepareStatement(msgQuery);
        pstmtMsg.setString(1, user);
        pstmtMsg.executeUpdate();

        response.sendRedirect("login.jsp?msg=Registration Successful");

      } else {
        response.sendRedirect("Register.jsp");
      }
    } catch (Exception e) {
        response.sendRedirect("Register.jsp?err=Something went wrong");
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