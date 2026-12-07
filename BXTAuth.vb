Imports System
Imports System.Security.Cryptography
Imports System.Security.Cryptography.X509Certificates
Imports System.Collections.Specialized
Imports System.Text
Imports System.Text.RegularExpressions
Imports System.Net
Imports System.IO
Imports System.Net.Security
Imports System.Runtime.Serialization
Imports System.Runtime.Serialization.Json
Imports System.Security.Principal
Imports System.Collections.Generic
Imports System.Windows.Forms

Namespace BXTAuth
    Public Class api
        Public name, ownerid, secret, version As String
        Public sessionid As String
        Public initialized As Boolean

        Private Shared _cloudflareCachedIp As String = Nothing

        Public Sub New(ByVal name As String, ByVal ownerid As String, ByVal secret As String, ByVal version As String)
            If String.IsNullOrWhiteSpace(name) OrElse String.IsNullOrWhiteSpace(ownerid) OrElse String.IsNullOrWhiteSpace(version) Then
                MessageBox.Show("Application not setup correctly.")
                Environment.Exit(0)
            End If

            Me.name = name
            Me.ownerid = ownerid
            Me.secret = secret
            Me.version = version
        End Sub

#Region "structures"
        <DataContract>
        Private Class response_structure
            <DataMember> Public Property success As Boolean
            <DataMember> Public Property response As String
            <DataMember> Public Property message As String
            <DataMember> Public Property download As String
            <DataMember> Public Property sessionid As String
            <DataMember(IsRequired:=False, EmitDefaultValue:=False)> Public Property info As user_data_structure
        End Class

        <DataContract>
        Private Class user_data_structure
            <DataMember> Public Property username As String
            <DataMember> Public Property ip As String
            <DataMember> Public Property hwid As String
            <DataMember> Public Property createdate As String
            <DataMember> Public Property lastlogin As String
            <DataMember> Public Property subscriptions As List(Of subscription_data)
        End Class

        <DataContract>
        Public Class subscription_data
            <DataMember> Public Property subscription As String
            <DataMember> Public Property expiry As String
            <DataMember> Public Property timeleft As String
        End Class
#End Region

        Private Shared Function ResolveViaCloudflareDns(ByVal host As String) As String
            If Not String.IsNullOrEmpty(_cloudflareCachedIp) Then Return _cloudflareCachedIp
            For Each dnsIp As String In New String() {"1.1.1.1", "1.0.0.1"}
                Try
                    Using doh As New WebClient()
                        doh.Proxy = Nothing
                        doh.Headers("Accept") = "application/dns-json"
                        Dim json As String = doh.DownloadString("https://" & dnsIp & "/dns-query?name=" & Uri.EscapeDataString(host) & "&type=A")
                        Dim m As Match = Regex.Match(json, """type""\s*:\s*1[^}]*""data""\s*:\s*""([0-9\.]+)""")
                        If m.Success Then
                            _cloudflareCachedIp = m.Groups(1).Value
                            Return _cloudflareCachedIp
                        End If
                    End Using
                Catch
                End Try
            Next
            Return Nothing
        End Function

        Public Sub init()
            Dim values_to_upload = New NameValueCollection From {
                {"type", "init"},
                {"ver", version},
                {"name", name},
                {"ownerid", ownerid}
            }
            Dim response = req(values_to_upload)
            If response = "BXTAuth_Invalid" Then
                MessageBox.Show("Application was not found.")
                Environment.Exit(0)
            End If
            Dim json = response_decoder.string_to_generic(Of response_structure)(response)
            If json.message = "invalidver" Then
                If Not String.IsNullOrEmpty(json.download) Then Process.Start(json.download)
                Environment.Exit(0)
            ElseIf Not json.success Then
                MessageBox.Show(json.message)
                Environment.Exit(0)
            Else
                sessionid = json.sessionid
                initialized = True
            End If
        End Sub

        Public Function login(ByVal username As String, ByVal pass As String) As Boolean
            Dim hwid = WindowsIdentity.GetCurrent().User.Value
            Dim values_to_upload = New NameValueCollection From {
                {"type", "login"},
                {"username", username},
                {"pass", pass},
                {"hwid", hwid},
                {"sessionid", sessionid},
                {"name", name},
                {"ownerid", ownerid}
            }
            Dim response = req(values_to_upload)
            Dim json = response_decoder.string_to_generic(Of response_structure)(response)
            If Not json.success Then
                MessageBox.Show(json.message)
                Return False
            Else
                load_user_data(json.info)
                Return True
            End If
        End Function

        Public Function register(ByVal username As String, ByVal pass As String, ByVal key As String) As Boolean
            Dim hwid = WindowsIdentity.GetCurrent().User.Value
            Dim values_to_upload = New NameValueCollection From {
                {"type", "register"},
                {"username", username},
                {"pass", pass},
                {"key", key},
                {"hwid", hwid},
                {"sessionid", sessionid},
                {"name", name},
                {"ownerid", ownerid}
            }
            Dim response = req(values_to_upload)
            Dim json = response_decoder.string_to_generic(Of response_structure)(response)
            If Not json.success Then
                MessageBox.Show(json.message)
                Return False
            Else
                load_user_data(json.info)
                Return True
            End If
        End Function

        Public Sub upgrade(ByVal username As String, ByVal key As String)
            Dim values_to_upload = New NameValueCollection From {
                {"type", "upgrade"},
                {"username", username},
                {"key", key},
                {"sessionid", sessionid},
                {"name", name},
                {"ownerid", ownerid}
            }
            Dim response = req(values_to_upload)
            Dim json = response_decoder.string_to_generic(Of response_structure)(response)
            MessageBox.Show(json.message)
        End Sub

        Public Function license(ByVal key As String) As Boolean
            Dim hwid = WindowsIdentity.GetCurrent().User.Value
            Dim values_to_upload = New NameValueCollection From {
                {"type", "license"},
                {"key", key},
                {"hwid", hwid},
                {"sessionid", sessionid},
                {"name", name},
                {"ownerid", ownerid}
            }
            Dim response = req(values_to_upload)
            Dim json = response_decoder.string_to_generic(Of response_structure)(response)
            If Not json.success Then
                MessageBox.Show(json.message)
                Return False
            Else
                load_user_data(json.info)
                Return True
            End If
        End Function

        Public Function [var](ByVal varid As String) As String
            Dim values_to_upload = New NameValueCollection From {
                {"type", "var"},
                {"varid", varid},
                {"sessionid", sessionid},
                {"name", name},
                {"ownerid", ownerid}
            }
            Dim response = req(values_to_upload)
            Dim json = response_decoder.string_to_generic(Of response_structure)(response)
            If Not json.success Then
                MessageBox.Show(json.message)
                Return ""
            End If
            Return json.message
        End Function

        Public Sub log(ByVal message As String)
            Dim values_to_upload = New NameValueCollection From {
                {"type", "log"},
                {"pcuser", Environment.UserName},
                {"message", message},
                {"sessionid", sessionid},
                {"name", name},
                {"ownerid", ownerid}
            }
            req(values_to_upload)
        End Sub

        Private Shared Function req(ByVal post_data As NameValueCollection) As String
            Try
                ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12
                ResolveViaCloudflareDns("bxthub.com")
                Using client As New WebClient()
                    client.Proxy = Nothing
                    client.Headers("User-Agent") = "BXTAuth"
                    Dim raw_response = client.UploadValues("https://bxthub.com/bxt-auth/api/1.2/", post_data)
                    Return Encoding.UTF8.GetString(raw_response)
                End Using
            Catch ex As Exception
                MessageBox.Show("Connection error: " & ex.Message)
                Environment.Exit(0)
                Return ""
            End Try
        End Function

#Region "user_data"
        Public user_data As New user_data_class()

        Public Class user_data_class
            Public Property key As String
            Public Property username As String
            Public Property ip As String
            Public Property hwid As String
            Public Property expiry As Date
            Public Property level As Integer
            Public Property subscriptions As List(Of subscription_data)
        End Class

        Private Sub load_user_data(ByVal data As user_data_structure)
            If data Is Nothing Then Return
            user_data.username = data.username
            user_data.key = data.username
            user_data.ip = data.ip
            user_data.hwid = data.hwid
            user_data.subscriptions = data.subscriptions
            If data.subscriptions IsNot Nothing AndAlso data.subscriptions.Count > 0 Then
                Dim expVal As Double = 0
                If Double.TryParse(data.subscriptions(0).expiry, expVal) Then
                    user_data.expiry = others.unix_to_date(expVal)
                End If
            End If
        End Sub
#End Region

        Private response_decoder As New json_wrapper(New response_structure())
    End Class

    Public Module others
        Public Function unix_to_date(ByVal unixTimeStamp As Double) As Date
            Return New DateTime(1970, 1, 1, 0, 0, 0, 0, DateTimeKind.Utc).AddSeconds(unixTimeStamp).ToLocalTime()
        End Function
    End Module

    Public Class json_wrapper
        Public Shared Function is_serializable(ByVal to_check As Type) As Boolean
            Return to_check.IsSerializable OrElse to_check.IsDefined(GetType(DataContractAttribute), True)
        End Function

        Public Sub New(ByVal obj_to_work_with As Object)
            current_object = obj_to_work_with
            Dim object_type = current_object.GetType()
            serializer = New DataContractJsonSerializer(object_type)
            If Not is_serializable(object_type) Then Throw New Exception($"the object {current_object} isn't a serializable")
        End Sub

        Public Function string_to_object(ByVal json As String) As Object
            Dim buffer = Encoding.UTF8.GetBytes(json)
            Using mem_stream = New MemoryStream(buffer)
                Return serializer.ReadObject(mem_stream)
            End Using
        End Function

        Public Function string_to_generic(Of T)(ByVal json As String) As T
            Return CType(string_to_object(json), T)
        End Function

        Private serializer As DataContractJsonSerializer
        Private current_object As Object
    End Class
End Namespace
