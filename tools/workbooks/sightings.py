"""One shape for every log: who did what, on which device, from which address, and how it ended."""

# function name in KQL -> (label in the page, body). Q is what was typed; Short is a person's name without the domain.
SOURCES = {
    "SignIns": (
        "Sign-ins",
        """SigninLogs
    | where UserPrincipalName has Q or IPAddress =~ Q or tostring(DeviceDetail.displayName) has Q
    | project TimeGenerated, Action = strcat("Sign-in: ", AppDisplayName), Who = UserPrincipalName, Device = tostring(DeviceDetail.displayName), Address = IPAddress, Object = AppDisplayName, Result = iff(ResultType == "0", "Success", "Failure"), Note = Both(Location, iff(ResultType == "0", "", strcat(ResultType, " ", ResultDescription)))""",
    ),
    "Directory": (
        "Entra ID changes",
        """AuditLogs
    | extend Who = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)), Address = tostring(InitiatedBy.user.ipAddress), Object = coalesce(tostring(TargetResources[0].userPrincipalName), tostring(TargetResources[0].displayName))
    | where Who has Q or Address =~ Q or Object has Q
    | project TimeGenerated, Action = OperationName, Who, Device = "", Address, Object, Result = iff(Result =~ "success", "Success", "Failure"), Note = Category""",
    ),
    "Office": (
        "Microsoft 365 audit",
        """OfficeActivity
    | where UserId has Q or ClientIP has Q or SourceFileName has Q
    | project TimeGenerated, Action = Operation, Who = UserId, Device = "", Address = ClientIP, Object = coalesce(SourceFileName, OfficeObjectId), Result = "Success", Note = iff(Operation has "InboxRule", Parameters, OfficeWorkload)""",
    ),
    "Azure": (
        "Azure activity",
        """AzureActivity
    | where Caller has Q or CallerIpAddress =~ Q or _ResourceId has Q
    | project TimeGenerated, Action = OperationNameValue, Who = Caller, Device = "", Address = CallerIpAddress, Object = _ResourceId, Result = iff(ActivityStatusValue startswith "Fail", "Failure", "Success"), Note = ResourceGroup""",
    ),
    "Mail": (
        "Email",
        """EmailEvents
    | where RecipientEmailAddress has Q or SenderFromAddress has Q or SenderFromDomain =~ Q or SenderIPv4 == Q or Subject has Q
    | project TimeGenerated, Action = strcat("Email ", tolower(EmailDirection), ", ", tolower(DeliveryAction)), Who = iff(EmailDirection == "Outbound", SenderFromAddress, RecipientEmailAddress), Device = "", Address = SenderIPv4, Object = iff(EmailDirection == "Outbound", RecipientEmailAddress, SenderFromAddress), Result = iff(DeliveryAction == "Blocked", "Failure", "Success"), Note = Both(Subject, ThreatTypes)""",
    ),
    "Clicks": (
        "URL clicks",
        """UrlClickEvents
    | where AccountUpn has Q or IPAddress == Q or Url has Q
    | project TimeGenerated, Action = case(ActionType == "ClickAllowed", "URL click allowed", IsClickedThrough, "URL click through warning", "URL click blocked"), Who = AccountUpn, Device = "", Address = IPAddress, Object = Url, Result = iff(ActionType == "ClickAllowed" or IsClickedThrough, "Success", "Failure"), Note = Both(Workload, ThreatTypes)""",
    ),
    "Processes": (
        "Device processes",
        """DeviceProcessEvents
    | where DeviceName has Q or AccountUpn has Q or AccountName =~ Short or FileName =~ Q or SHA256 =~ Q
    | project TimeGenerated, Action = strcat("Process created: ", FileName), Who = coalesce(AccountUpn, AccountName), Device = DeviceName, Address = "", Object = FileName, Result = "Success", Note = ProcessCommandLine""",
    ),
    "Network": (
        "Device network",
        """DeviceNetworkEvents
    | where DeviceName has Q or RemoteIP == Q or RemoteUrl has Q or InitiatingProcessAccountUpn has Q
    | project TimeGenerated, Action = strcat("Connection: ", InitiatingProcessFileName), Who = InitiatingProcessAccountUpn, Device = DeviceName, Address = RemoteIP, Object = RemoteUrl, Result = iff(ActionType has "Fail", "Failure", "Success"), Note = strcat("Port ", RemotePort)""",
    ),
    "Files": (
        "Device files",
        """DeviceFileEvents
    | where DeviceName has Q or FileName =~ Q or SHA256 =~ Q or FileOriginUrl has Q or InitiatingProcessAccountName =~ Short
    | project TimeGenerated, Action = strcat("File created: ", InitiatingProcessFileName), Who = coalesce(InitiatingProcessAccountUpn, InitiatingProcessAccountName), Device = DeviceName, Address = "", Object = FileName, Result = "Success", Note = Both(FolderPath, FileOriginUrl)""",
    ),
    "Logons": (
        "Device logons",
        """DeviceLogonEvents
    | where DeviceName has Q or AccountName =~ Short or RemoteIP == Q
    | project TimeGenerated, Action = strcat("Logon: ", LogonType), Who = AccountName, Device = DeviceName, Address = RemoteIP, Object = "", Result = iff(ActionType == "LogonSuccess", "Success", "Failure"), Note = Both(iff(IsLocalAdmin, "Local administrator", ""), FailureReason)""",
    ),
    "Domain": (
        "Active Directory",
        """union isfuzzy=true
        (IdentityLogonEvents
        | where AccountUpn has Q or AccountName =~ Short or DeviceName has Q or TargetDeviceName has Q or IPAddress == Q
        | project TimeGenerated, Action = strcat("Logon: ", Protocol, ", ", LogonType), Who = AccountUpn, Device = DeviceName, Address = IPAddress, Object = TargetDeviceName, Result = iff(ActionType == "LogonSuccess", "Success", "Failure"), Note = FailureReason),
        (IdentityDirectoryEvents
        | where AccountUpn has Q or AccountName =~ Short or DeviceName has Q or TargetAccountUpn has Q or IPAddress == Q
        | project TimeGenerated, Action = ActionType, Who = AccountUpn, Device = DeviceName, Address = IPAddress, Object = coalesce(TargetAccountUpn, TargetDeviceName), Result = "Success", Note = tostring(AdditionalFields)),
        (IdentityQueryEvents
        | where AccountUpn has Q or AccountName =~ Short or DeviceName has Q or IPAddress == Q
        | project TimeGenerated, Action = ActionType, Who = AccountUpn, Device = DeviceName, Address = IPAddress, Object = QueryTarget, Result = "Success", Note = Query)""",
    ),
    "CloudApps": (
        "Cloud apps",
        """CloudAppEvents
    | where AccountDisplayName has Q or AccountId has Q or IPAddress == Q or ObjectName has Q
    | project TimeGenerated, Action = ActionType, Who = AccountDisplayName, Device = "", Address = IPAddress, Object = ObjectName, Result = "Success", Note = Application""",
    ),
    "Firewall": (
        "Firewalls and proxies",
        """CommonSecurityLog
    | where SourceIP == Q or DestinationIP == Q or SourceUserName has Q or DestinationHostName has Q or DeviceName has Q or RequestURL has Q
    | project TimeGenerated, Action = strcat(DeviceProduct, " ", DeviceAction), Who = SourceUserName, Device = coalesce(DeviceName, Computer), Address = iff(SourceIP == Q, DestinationIP, SourceIP), Object = coalesce(DestinationHostName, RequestURL), Result = iff(DeviceAction has_any ("deny", "drop", "block", "reset"), "Failure", "Success"), Note = Activity""",
    ),
}

TABLES = [
    "SigninLogs",
    "AuditLogs",
    "OfficeActivity",
    "AzureActivity",
    "EmailEvents",
    "UrlClickEvents",
    "DeviceProcessEvents",
    "DeviceNetworkEvents",
    "DeviceFileEvents",
    "DeviceLogonEvents",
    "IdentityLogonEvents",
    "IdentityDirectoryEvents",
    "IdentityQueryEvents",
    "CloudAppEvents",
    "CommonSecurityLog",
]


def functions():
    out = []
    for name, (label, body) in SOURCES.items():
        if body.startswith("union"):
            out.append(
                f'let {name} = (From:datetime, To:datetime) {{ {body}\n    | where TimeGenerated between (From .. To)\n    | extend Source = "{label}" }};'
            )
        else:
            first, rest = body.split("\n", 1)
            out.append(
                f'let {name} = (From:datetime, To:datetime) {{ {first}\n    | where TimeGenerated between (From .. To)\n{rest}\n    | extend Source = "{label}" }};'
            )
    return "\n".join(out) + "\n"


OPTIONS = [(f"{n}(From, To)", label) for n, (label, _) in SOURCES.items()]
