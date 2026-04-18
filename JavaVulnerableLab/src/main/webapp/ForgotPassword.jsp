<%@page import="org.cysecurity.cspf.jvl.model.DBConnect"%>
<%@page import="java.sql.PreparedStatement"%>
<%@page import="java.sql.ResultSet"%>
<%@page import="java.sql.Connection"%>
<%@page import="org.apache.commons.text.StringEscapeUtils"%>
<%@page import="org.cysecurity.cspf.jvl.controller.CSRFTokenUtil"%>
<%@ include file="header.jsp" %>
     <script type="text/javascript">  
              $(document).ready(function(){  
                  $("#username").change(function(){  
                      var username = $(this).val();  
                      $.getJSON("UsernameCheck.do","username="+username,function(result)
                      {
                          if(result.available==1)
                          {
                          $("#status").html("<b style='color:green'>&#10004;</b>");
                           }
                           else
                           {
                               $("#status").html("<b style='color:red'>&#10006; username doesn't exist</b>");
                           }
                          
                      });
                  });  
              });  
            </script> 
            
Password Recovery: 
<form action="ForgotPassword.jsp" method="post">
    <input type="hidden" name="csrf_token" value="<%= CSRFTokenUtil.generateToken(session) %>" />
<table> 
<tr><td>Username: </td><td><input type="text" name="username" id="username"/></td><td><span id="status"></span></td></tr>
<tr><td>What's Your Pet's name?: </td><td><input type="text" name="secret" /></td></tr>
<tr><td><input type="submit" name="GetPassword" value="GetPassword"/></td></tr>
</table>  
</form><br/>
 
<%
if(request.getParameter("GetPassword")!=null)
{
    // 1. VALIDAÇÃO ANTI-CSRF
    String csrfToken = request.getParameter("csrf_token");
    if (!CSRFTokenUtil.isValid(session, csrfToken)) {
        out.print("<b class='fail'>Ataque CSRF detetado! Pedido bloqueado.</b>");
    } 
    else 
    {
        String user = request.getParameter("username");
        String secret = request.getParameter("secret");
        
        if (user != null && secret != null) {
            Connection con = new DBConnect().connect(getServletContext().getRealPath("/WEB-INF/config.properties"));
            PreparedStatement pstmt = null;
            ResultSet rs = null;
            
            try {
                // 2. CORREÇÃO SQLi: PreparedStatement em vez de Statement
                String query = "SELECT * FROM users WHERE username=? AND secret=?";
                pstmt = con.prepareStatement(query);
                pstmt.setString(1, user.trim());
                pstmt.setString(2, secret);
                
                rs = pstmt.executeQuery();
                
                if(rs != null && rs.next()){
                    // 3. CORREÇÃO XSS: Higienização da saída para o ecrã
                    String safeUsername = StringEscapeUtils.escapeHtml4(rs.getString("username"));
                    String safePassword = StringEscapeUtils.escapeHtml4(rs.getString("password"));
                    
                    out.print("Hello " + safeUsername + ", <b class='success'> Your Password is: " + safePassword + "</b>");
                }
                else
                {
                    out.print("<b class='fail'> Secret/Username is wrong</b>");
                }
            } catch(Exception e) {
                out.print("<b class='fail'> An error occurred during recovery.</b>");
            } finally {
                if (rs != null) try { rs.close(); } catch(Exception e) {}
                if (pstmt != null) try { pstmt.close(); } catch(Exception e) {}
                if (con != null) try { con.close(); } catch(Exception e) {}
            }
        }
    }
}
%>
               
 <%@ include file="footer.jsp" %>