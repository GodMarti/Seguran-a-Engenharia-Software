<%@page import="org.apache.commons.text.StringEscapeUtils"%>
<%@page import="org.cysecurity.cspf.jvl.controller.CSRFTokenUtil"%>
<%@ include file="header.jsp" %>
   
 <%
 String username="";
 
 Cookie[] cookies = request.getCookies();
 if (cookies != null) {
  for (Cookie c : cookies) {
        if ("username".equals(c.getName())) {
         username= c.getValue();
        }
  }
 }
 %>
<form action="LoginValidator" method="post">
    <%-- NOVO: CAMPO ESCONDIDO PARA CSRF --%>
    <input type="hidden" name="csrf_token" value="<%= CSRFTokenUtil.generateToken(session) %>" />

<table> 
    <tr><td>UserName: </td><td><input type="text" name="username" value="<%=StringEscapeUtils.escapeHtml4(username)%>" /></td></tr>
<tr><td>Password :</td><td><input type="password" name="password" value=""/></td></tr>
<tr><td>Remember me: </td><td><input type="checkbox" name="RememberMe" checked/></td></tr>
<tr><td><input type="submit" name="Login" value="Login"/></td></tr>
<tr><td></td><td class="fail">
    <% 
       if(request.getParameter("err")!=null){
           out.print(StringEscapeUtils.escapeHtml4(request.getParameter("err")));
       } 
    %>
</td></tr>
</table>  
</form>
  <br/>
  <a href="ForgotPassword.jsp">Forgot Password?</a>
  <%@ include file="footer.jsp" %>