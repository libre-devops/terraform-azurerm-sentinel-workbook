import data as w
import wb
from common import PRE, D, header, live, sample, summary

ABOUT = """
### Definitions
- **Unusual attribute**: attribute of an activity that Defender for Cloud Apps marks as uncommon for the account, for example its country or internet provider. **First seen** means that the account never had it before.
- **Sensitive activity**: consent to an application, role assignment, inbox or transport rule, mailbox permission, sharing policy, credential of an application.
- **Anyone link**: sharing link that works without signing in.
- **External domain**: domain of a guest or recipient that an item was shared with. **Private mail** is a domain of a public mail service.
- **Application access**: activity through an OAuth application instead of by the user.
- **Wide permissions**: permissions to change mail, files, sites, the directory or roles.
- **Usual volume**: average per day in the previous period of the same length.
- **Prompt injection**: instructions in a prompt or in a file that try to change what Copilot does. Copilot reports both. It records the ID of a sensitivity label, not its name.
"""

READS = [
    ("CloudAppEvents", "Activities, sharing, applications, Copilot", "Microsoft Defender XDR connector, cloud app events"),
    ("IdentityInfo", "Account name, department and roles", "Sentinel settings, UEBA"),
    ("AuditLogs", "Consents", "Microsoft Entra ID connector"),
    ("SigninLogs", "Names of applications", "Microsoft Entra ID connector"),
    ("AADServicePrincipalSignInLogs", "Names of applications", "Microsoft Entra ID connector"),
]

# activity (lower case, no full stop), what it means, weight: 3 sensitive, 2 relevant
SENSITIVE = [
    ("consent to application", "Consent to an application", 3),
    ("add delegated permission grant", "Permission granted to an application", 3),
    ("add app role assignment grant to user", "Application assigned to a user", 2),
    ("add service principal credentials", "Credential added to an application", 3),
    ("add service principal", "Application added", 2),
    ("add member to role", "Role assigned", 3),
    ("add-rolegroupmember", "Exchange role assigned", 3),
    ("new-inboxrule", "Inbox rule created", 3),
    ("set-inboxrule", "Inbox rule changed", 3),
    ("updateinboxrules", "Inbox rule changed", 3),
    ("new-transportrule", "Transport rule created", 3),
    ("set-transportrule", "Transport rule changed", 3),
    ("add-mailboxpermission", "Mailbox permission added", 3),
    ("set-mailbox", "Mailbox settings changed", 2),
    ("sharingpolicychanged", "Sharing policy changed", 3),
    ("sitecollectionadminadded", "Site administrator added", 3),
    ("set federation settings on domain", "Domain federation changed", 3),
    ("set domain authentication", "Domain authentication changed", 3),
    ("memberadded", "Member added to a team", 2),
    ("anonymouslinkcreated", "Anyone link created", 2),
    ("filedownloaded", "File downloaded", 2),
    ("filesyncdownloadedfull", "File synchronized to a device", 2),
    ("filedeleted", "File deleted", 2),
    ("filesensitivitylabelremoved", "Sensitivity label removed", 3),
    ("filesensitivitylabelchanged", "Sensitivity label changed", 2),
]

CORE = (
    PRE
    + r"""
let Since = datetime({TimeRange:startISO});
let Until = datetime({TimeRange:endISO});
let Length = Until - Since;
let People = materialize(IdentityInfo
    | where TimeGenerated > T0 - 14d
    | summarize arg_max(TimeGenerated, AccountUPN, Department, JobTitle, AssignedRoles) by Id = tolower(AccountObjectId)
    | where isnotempty(Id)
    | project Id, Upn = tolower(AccountUPN), Department, JobTitle, Roles = strcat_array(AssignedRoles, ", "));
let Named = (T:(AccountObjectId:string, AccountId:string, AccountDisplayName:string)) {
    T
    | extend Id = tolower(AccountObjectId)
    | lookup kind=leftouter People on Id
    | extend Account = tolower(coalesce(Upn, iff(AccountId has "@", AccountId, ""), AccountDisplayName, AccountId))
};
let Events = CloudAppEvents | where TimeGenerated between (Since .. Until);
let Item = (Name:string) { iff(Name has "/", url_decode(tostring(split(Name, "/")[-1])), Name) };
"""
)

UNUSUAL = (
    r"""
let Sensitive = datatable(Act:string, What:string, Weight:int)[
    """
    + ",\n    ".join(f'"{a}", "{b}", {c}' for a, b, c in SENSITIVE)
    + r"""];
let Odd = materialize(Events
    | extend Act = trim_end(@"\.", tolower(ActionType))
    | lookup kind=leftouter Sensitive on Act
    | where array_length(UncommonForUser) > 0 or (Weight == 3 and IsAdminOperation == false)
    | invoke Named()
    | mv-apply Part = iff(array_length(UncommonForUser) > 0, UncommonForUser, dynamic([""])) to typeof(string) on (
        extend Days = toint(tostring(LastSeenForUser[Part]))
        | extend Name = case(Part == "ISP", "Internet provider", Part == "CountryCode", "Country", Part == "ActionType", "Activity", Part == "UserAgent", "User agent", Part == "IPAddress", "IP address", Part == "ObjectName", "Object", Part == "OSPlatform", "Operating system", Part == "ActivityType", "Activity type", Part)
        | extend Text = case(Part == "", "", Days < 0, strcat(Name, " first seen"), Days > 0, strcat(Name, " last seen ", Days, " days ago"), Name)
        | summarize Parts = make_set_if(Part, Part != ""), Why = strcat_array(make_list_if(Text, Text != ""), ", "))
    | extend Place = Parts has_any ("ISP", "CountryCode", "City"), New = Parts has "ActionType", Weight = coalesce(Weight, 1), What = coalesce(What, ActionType)
    | extend Rank = case(Weight == 3 and Place, 0, Weight == 3 and New, 1, Weight == 2 and Place, 1, Place or New, 2, 3)
    | extend Level = case(Rank == 0, "Critical", Rank == 1, "High", Rank == 2, "Medium", "Low")
    | project Time = TimeGenerated, Rank, Level, Account, Department, JobTitle, What, Object = Item(ObjectName), Application, Why, Parts, IPAddress, CountryCode, ISP, IsAdminOperation);
"""
)

SHARED = r"""
let Domain = (Name:string) { tolower(case(Name contains "#ext#", extract(@"_([^_#]+)#", 1, tolower(Name)), Name has "@", tostring(split(Name, "@")[1]), "")) };
let PrivateMail = @'(?i)(^|[^a-z0-9.-])(gmail|googlemail|outlook|hotmail|live|msn|yahoo|ymail|icloud|me|mac|aol|gmx|web|proton|protonmail|tutanota|freemail|zoho|yandex|qq|163)\.';
let Shares = materialize(CloudAppEvents
    | where TimeGenerated > Since - Length and TimeGenerated <= Until and ActionType in ("AnonymousLinkCreated", "AnonymousLinkUpdated", "AnonymousLinkUsed", "SharingInvitationCreated", "AddedToSecureLink", "SecureLinkCreated", "SecureLinkUsed", "CompanyLinkCreated")
    | invoke Named()
    | extend With = tostring(RawEventData.TargetUserOrGroupName), Type = tostring(RawEventData.TargetUserOrGroupType)
    | extend Way = case(ActionType startswith "Anonymous", "Anyone link", ActionType == "CompanyLinkCreated", "Organization link", ActionType == "SecureLinkCreated", "Specific people", "Guest"), Out = iff(Type =~ "Guest" or With contains "#ext#", Domain(With), "")
    | project Time = TimeGenerated, Act = ActionType, Way, Key = tolower(ObjectName), Object = Item(ObjectName), Account, Out, With, IPAddress, CountryCode, Now = TimeGenerated >= Since);
let Items = materialize(Shares
    | where Now
    | summarize Links = countif(Act == "AnonymousLinkCreated"), Opened = countif(Act == "AnonymousLinkUsed"), Ips = dcountif(IPAddress, Act == "AnonymousLinkUsed"), Guests = make_set_if(With, isnotempty(Out), 10), Domains = make_set_if(Out, isnotempty(Out), 10), Owner = take_anyif(Account, Act != "AnonymousLinkUsed"), First = min(Time), Last = max(Time) by Key, Object
    | where Links + Opened > 0 or array_length(Domains) > 0
    | extend Name = Object matches regex @"(?i)({SensitiveNames})", Private = array_length(Domains) > 0 and tostring(Domains) matches regex PrivateMail
    | extend Rank = case(Name and (Opened > 0 or Private), 0, Opened > 0 or Private, 1, Links > 0 and Name, 1, Links > 0 or Name, 2, 3)
    | extend Level = case(Rank == 0, "Critical", Rank == 1, "High", Rank == 2, "Medium", "Low"));
"""

APPS = r"""
let AppNames = materialize(union
    (SigninLogs | where TimeGenerated > T0 - 14d | distinct AppId, Name = AppDisplayName),
    (AADServicePrincipalSignInLogs | where TimeGenerated > T0 - 14d | distinct AppId, Name = ServicePrincipalName),
    (CloudAppEvents | where TimeGenerated > T0 - 90d and ActionType startswith "Consent to application" and isnotempty(OAuthAppId) | distinct AppId = OAuthAppId, Name = ObjectName)
    | where isnotempty(AppId) and isnotempty(Name)
    | summarize Name = take_any(Name) by AppId);
let KnownIds = toscalar(AppNames | summarize make_set(AppId, 100000));
let Consents = materialize(union
    (CloudAppEvents | where TimeGenerated > T0 - 90d and ActionType startswith "Consent to application" | invoke Named()
        | project TimeGenerated, Asked = ObjectName, Account, IPAddress, Odd = tolong(coalesce(array_length(UncommonForUser), 0)), Text = tostring(RawEventData), Ids = strcat(OAuthAppId, " ", tostring(RawEventData.Target), " ", tostring(RawEventData.ObjectId))),
    (AuditLogs | where TimeGenerated > T0 - 90d and OperationName startswith "Consent to application" and Result =~ "success"
        | project TimeGenerated, Asked = tostring(TargetResources[0].displayName), Account = tolower(tostring(InitiatedBy.user.userPrincipalName)), IPAddress = tostring(InitiatedBy.user.ipAddress), Odd = tolong(0), Text = tostring(TargetResources), Ids = tostring(AdditionalDetails))
    | extend Found = set_intersect(extract_all(@"([A-Za-z0-9]+(?:-[A-Za-z0-9]+)+)", Ids), KnownIds)
    | extend Scopes = extract_all(@"([A-Z][A-Za-z]+(?:\.[A-Za-z]+)+)", Text)
    | mv-apply S = Scopes to typeof(string) on (summarize Scopes = make_set_if(S, S matches regex @"^(Mail|MailboxSettings|Files|Sites|Directory|RoleManagement|Application|Calendars|Chat|Contacts|User|Group|Notes|Tasks|AuditLog|full_access_as_app|EWS)\."))
    | extend Strong = tostring(Scopes) matches regex @"(Mail\.(ReadWrite|Send)|MailboxSettings\.ReadWrite|Files\.ReadWrite|Sites\.(FullControl|ReadWrite|Manage)|Directory\.(ReadWrite|AccessAsUser)|RoleManagement|Application\.ReadWrite|EWS\.)"
    | summarize arg_min(TimeGenerated, By = Account), Latest = max(TimeGenerated), Odd = max(Odd), Scopes = make_set(Scopes), Strong = max(toint(Strong)), AppId = take_anyif(tostring(Found[0]), array_length(Found) > 0) by Asked
    | extend AppId = coalesce(AppId, Asked));
let Used = materialize(CloudAppEvents
    | where TimeGenerated > Since - Length and TimeGenerated <= Until and isnotempty(OAuthAppId) and not(ActionType startswith "Consent to")
    | invoke Named()
    | summarize N = countif(TimeGenerated >= Since), Before = countif(TimeGenerated < Since), Mail = countif(TimeGenerated >= Since and ActionType == "MailItemsAccessed"), Sent = countif(TimeGenerated >= Since and ActionType in ("Send", "SendAs", "SendOnBehalf")), Files = countif(TimeGenerated >= Since and ActionType startswith "File"), Accounts = make_set_if(Account, TimeGenerated >= Since, 50), Last = max(TimeGenerated) by AppId = OAuthAppId);
let Apps = materialize(Used
    | where N > 0
    | join kind=fullouter (Consents) on AppId
    | extend AppId = coalesce(AppId, AppId1)
    | lookup kind=leftouter AppNames on AppId
    | extend Name = coalesce(Name, Asked, AppId), Fresh = coalesce(Latest > T0 - 30d, false), N = coalesce(N, 0), Before = coalesce(Before, 0), Mail = coalesce(Mail, 0), Sent = coalesce(Sent, 0), Files = coalesce(Files, 0), Strong = coalesce(Strong, 0), Odd = coalesce(Odd, 0), Few = array_length(Accounts) between (1 .. 2)
    | extend Rank = case(Strong == 1 and Odd > 0, 0, Strong == 1 and Fresh and Few, 0, Strong == 1 and (Fresh or Few), 1, N > 0 and Before == 0, 2, Strong == 1, 2, 3)
    | extend Why = strcat_array(set_difference(pack_array(iff(Odd > 0, "Consent with unusual attributes", ""), iff(Strong == 1, "Wide permissions", ""), iff(Fresh, "Consent in the last 30 days", ""), iff(Few, Some(array_length(Accounts), "account", "accounts"), ""), iff(N > 0 and Before == 0, "No activity in the previous period", "")), dynamic([""])), ", ")
    | extend Level = case(Rank == 0, "Critical", Rank == 1, "High", Rank == 2, "Medium", "Low"));
"""

VOLUME = r"""
let Bulk = materialize(CloudAppEvents
    | where TimeGenerated > Since - Length and TimeGenerated <= Until and ActionType in ("FileDownloaded", "FileSyncDownloadedFull", "FileDeleted", "FileRecycled", "FileDeletedFirstStageRecycleBin", "FileSensitivityLabelRemoved", "SensitivityLabelRemoved", "FileSensitivityLabelChanged", "SensitivityLabelUpdated")
    | extend Kind = case(ActionType contains "Label", "Label", ActionType startswith "FileDeleted" or ActionType == "FileRecycled", "Deleted", "Downloaded")
    | summarize N = count(), Names = make_set(Item(ObjectName), 5), Ips = make_set(IPAddress, 3), Odd = countif(array_length(UncommonForUser) > 0), First = min(TimeGenerated), Last = max(TimeGenerated) by AccountObjectId, AccountId, AccountDisplayName, Kind, Day = startofday(TimeGenerated)
    | extend Now = Day >= startofday(Since));
let Heavy = materialize(Bulk
    | summarize Usual = 1.0 * sumif(N, not(Now)) / max_of(1.0, Length / 1d), arg_max(iff(Now, N, 0), Day, Names, Ips, Odd, First, Last), Now = sumif(N, Now) by AccountObjectId, AccountId, AccountDisplayName, Kind
    | project-rename Peak = max_
    | where Now > 0
    | extend Rank = case(Kind == "Label", 1, Peak >= 100 and Peak > 10 * Usual, 0, Peak >= 30 and Peak > 5 * Usual, 1, 3)
    | where Rank < 3 or Kind == "Label"
    | extend Level = case(Rank == 0, "Critical", Rank == 1, "High", "Low")
    | invoke Named());
"""

COPILOT = r"""
let Asks = materialize(Events
    | where ActionType == "CopilotInteraction"
    | invoke Named()
    | extend X = RawEventData.CopilotEventData, Row = new_guid()
    | extend Files = X.AccessedResources
    | mv-apply M = iff(array_length(X.Messages) > 0, X.Messages, dynamic([0])) on (summarize Jail = countif(tobool(M.JailbreakDetected) == true) > 0)
    | mv-apply F = iff(array_length(Files) > 0, Files, dynamic([0])) on (summarize Inject = countif(tobool(F.XPIADetected) == true) > 0, Labels = countif(isnotempty(tostring(F.SensitivityLabelId))))
    | project Time = TimeGenerated, Account, Department, Host = coalesce(tostring(X.AppHost), "Not recorded"), Files, Jail, Inject, Labels);
let Opened = materialize(Asks
    | mv-expand F = Files
    | project Time, Account, Department, Host, Object = coalesce(tostring(F.Name), Item(tostring(F.SiteUrl))), Label = tostring(F.SensitivityLabelId), Site = tostring(F.SiteUrl), Inject = tobool(F.XPIADetected) == true, Blocked = isnotempty(tostring(F.PolicyDetails)) and tostring(F.PolicyDetails) !in ("[]", "{}"));
"""


def level_icons(width="12ch"):
    return wb.icons("Level", [("Critical", "4"), ("High", "Sev0"), ("Medium", "Sev1"), ("Low", "Sev2")], default="info", width=width)


# the sample company's cloud apps, plus a mass download, a removed label and Copilot detections
STORY = (
    w.CLOUDAPPS.replace("let CloudAppEvents = materialize(", "let BaseCloudApps = materialize(")
    + r"""
let CloudAppEvents = materialize(union
    (BaseCloudApps | where ObjectName != "Payroll-2026.xlsx"),
    (range N from 1 to 236 step 1
        | extend Which = tostring(dynamic(["Payroll-2026.xlsx", "Salary bands 2027.xlsx", "Bank details suppliers.xlsx", "Year end close.docx", "Pension run.csv", "Contracts index.xlsx"])[toint(N % 6)])
        | project TimeGenerated = T0 - 46.7h + N * 4s, Application = "Microsoft SharePoint Online", ActionType = "FileDownloaded", ActivityType = "Download", AccountId = "maya.chen", AccountType = "Regular", AccountDisplayName = "maya.chen", AccountObjectId = "maya.chen", IPAddress = "203.0.113.77", City = "", CountryCode = "NL", ISP = "Example Hosting", UserAgent = "", IsAdminOperation = false, IsAnonymousProxy = false, IsExternalUser = false, ObjectName = strcat("https://example.sharepoint.com/sites/finance/", iff(N <= 6, "", strcat(N, "/")), Which), ObjectType = "File", OAuthAppId = "", UncommonForUser = iff(N <= 2, dynamic(["ISP", "CountryCode", "ObjectName"]), dynamic([])), LastSeenForUser = iff(N <= 2, dynamic({"ISP": "5", "CountryCode": "5"}), dynamic({})), RawEventData = dynamic({}), ActivityObjects = dynamic([])),
    (datatable(Hours:real, ActionType:string, Who:string, Object:string, Raw:string)[
        46.4, "FileSensitivityLabelRemoved", "maya.chen", "Salary bands 2027.xlsx", "{}",
        46.1, "SharingInvitationCreated", "maya.chen", "Salary bands 2027.xlsx", "{\"TargetUserOrGroupType\":\"Guest\",\"TargetUserOrGroupName\":\"m.backup.77@freemail.example\"}",
        88.0, "AddedToSecureLink", "luca.moreau", "Tender 9.pdf", "{\"TargetUserOrGroupType\":\"Guest\",\"TargetUserOrGroupName\":\"sales@northlaw.example\"}",
        61.0, "FileSensitivityLabelChanged", "hana.sato", "Board pack 4.pdf", "{}",
        20.3, "CopilotInteraction", "maya.chen", "", "{\"CopilotEventData\":{\"AppHost\":\"Office\",\"Messages\":[{\"isPrompt\":true,\"JailbreakDetected\":true}],\"AccessedResources\":[{\"Name\":\"Salary bands 2027.xlsx\",\"SensitivityLabelId\":\"Highly Confidential\"}]}}",
        29.5, "CopilotInteraction", "omar.haddad", "", "{\"CopilotEventData\":{\"AppHost\":\"Outlook\",\"Messages\":[{\"isPrompt\":true,\"JailbreakDetected\":false}],\"AccessedResources\":[{\"Name\":\"RE: Delivery schedule\",\"SensitivityLabelId\":\"\",\"XPIADetected\":true}]}}"]
        | project TimeGenerated = T0 - Hours * 1h, Application = iff(ActionType == "CopilotInteraction", "Microsoft 365 Copilot", "Microsoft SharePoint Online"), ActionType, ActivityType = "Basic", AccountId = Who, AccountType = "Regular", AccountDisplayName = Who, AccountObjectId = Who, IPAddress = "192.0.2.10", City = "", CountryCode = "GB", ISP = "Example Broadband", UserAgent = "", IsAdminOperation = false, IsAnonymousProxy = false, IsExternalUser = false, ObjectName = Object, ObjectType = "File", OAuthAppId = "", UncommonForUser = dynamic([]), LastSeenForUser = dynamic({}), RawEventData = todynamic(Raw), ActivityObjects = dynamic([])));
let SigninLogs = datatable(TimeGenerated:datetime, AppId:string, AppDisplayName:string)[datetime(2020-01-01), "", ""] | extend TimeGenerated = T0 - 1h | take 0
    | union (datatable(AppId:string, AppDisplayName:string)["app-crm", "Customer Records", "app-survey", "Quick Survey"] | extend TimeGenerated = T0 - 1h);
let AADServicePrincipalSignInLogs = datatable(TimeGenerated:datetime, AppId:string, ServicePrincipalName:string)[];
"""
)


def build():
    b = wb.Book("Microsoft Defender for Cloud Apps")
    header(
        b,
        "Microsoft Defender for Cloud Apps",
        "Unusual activity, external sharing, OAuth applications, file downloads, administrator activity and Copilot use.",
        (7 * D, [D, 3 * D, 7 * D, 14 * D, 30 * D]),
        ABOUT,
        READS,
        live(["CloudAppEvents", "IdentityInfo", "AuditLogs", "SigninLogs", "AADServicePrincipalSignInLogs"]),
        sample(
            w.NAMES,
            w.PEOPLE,
            w.DIRECTORY,
            w.IDENTITY.replace("let IdentityInfo =", "let PlainIdentity ="),
            'let IdentityInfo = PlainIdentity | extend AccountObjectId = tostring(split(AccountUPN, "@")[0]);',
            STORY,
        ),
        multi=False,
        extra=[
            wb.p_text(
                b,
                "SensitiveNames",
                "Sensitive file names",
                "payroll|salary|customer|board|contract|tender|password|secret|confidential|passport|bank|invoice",
                desc="Regular expression for names of files that must not leave the organization.",
            )
        ],
        after=[wb.p_book(b, "EntityBook", "Entity investigation")],
    )

    def entity(name, param):
        return wb.links(
            b,
            name,
            [
                wb.open_book(
                    "EntityBook",
                    "Open entity investigation: {" + param + "}",
                    [("Entity", param), ("Workspace", "Workspace"), ("Data", "Data"), ("TimeRange", "TimeRange")],
                )
            ],
            visible=[wb.when("EntityBook", "", "isNotEqualTo"), wb.when(param, "", "isNotEqualTo")],
        )

    b.add(
        summary(
            "summary",
            CORE
            + UNUSUAL
            + SHARED
            + APPS
            + VOLUME
            + COPILOT
            + """
let Volume = toscalar(Events | summarize bag_pack("N", count(), "People", dcount(AccountObjectId), "Apps", dcount(Application), "Proxy", countif(IsAnonymousProxy == true)));
let Checks = union
    (print O = 1, State = "Info", Check = "Activities", Result = Thousands(tolong(Volume.N)), Details = strcat(Some(tolong(Volume.People), "account", "accounts"), ", ", Some(tolong(Volume.Apps), "application", "applications"))),
    (Odd | where Rank <= 1 | order by Rank asc, Time desc | summarize Worst = min(Rank), N = dcount(Account), L = make_set(strcat(Account, ": ", tolower(What)), 3)
        | project O = 2, State = case(N == 0, "Healthy", Worst == 0, "Critical", "Warning"), Check = "Unusual sensitive activity", Result = iff(N == 0, "None", Some(N, "account", "accounts")), Details = strcat_array(L, ", ")),
    (Items | where Links + Opened > 0 | summarize Links = sum(Links), Opened = sum(Opened), Bad = countif(Rank == 0), L = make_list_if(Object, Rank == 0, 3)
        | project O = 3, State = case(Bad > 0, "Critical", Opened > 0, "Warning", "Healthy"), Check = "Anyone links", Result = iff(Links + Opened == 0, "None", strcat(Some(Links, "link", "links"), " created, opened ", Some(Opened, "time", "times"))), Details = strcat_array(L, ", ")),
    (Shares | where isnotempty(Out) | summarize Now = countif(Now), Before = countif(not(Now)) by Out | where Now > 0 | extend Private = Out matches regex PrivateMail | summarize N = count(), New = countif(Before == 0), Private = countif(Private), L = make_list_if(Out, Before == 0 or Private, 3)
        | project O = 4, State = case(Private > 0, "Critical", New > 0, "Warning", "Healthy"), Check = "External domains", Result = iff(N == 0, "None", strcat(Some(N, "domain", "domains"), ", ", New, " new, ", Private, " private mail")), Details = strcat_array(L, ", ")),
    (Apps | where Rank <= 1 | order by Rank asc | summarize Worst = min(Rank), N = count(), L = make_list(strcat(Name, iff(Mail > 0, strcat(" read mail ", Mail, " times"), "")), 3)
        | project O = 5, State = case(N == 0, "Healthy", Worst == 0, "Critical", "Warning"), Check = "OAuth applications", Result = iff(N == 0, "None to review", strcat(Some(N, "application", "applications"), " to review")), Details = strcat_array(L, ", ")),
    (Heavy | order by Rank asc, Peak desc | summarize Worst = min(Rank), N = dcount(Account), L = make_list(strcat(Account, ": ", iff(Kind == "Label", "sensitivity label changed", strcat(Thousands(Peak), " files ", tolower(Kind), " in a day"))), 3)
        | project O = 6, State = case(N == 0, "Healthy", Worst == 0, "Critical", "Warning"), Check = "Files", Result = iff(N == 0, "Usual volume", strcat(Some(N, "account", "accounts"), " to review")), Details = strcat_array(L, ", ")),
    (Asks | summarize N = count(), Who = dcount(Account), Hits = countif(Jail or Inject)
        | project O = 7, State = iff(Hits > 0, "Warning", "Healthy"), Check = "Copilot", Result = iff(Hits > 0, Some(Hits, "prompt injection", "prompt injections"), "No prompt injection"), Details = strcat(Thousands(N), " interactions by ", Some(Who, "account", "accounts"))),
    (print N = tolong(Volume.Proxy) | project O = 8, State = iff(N > 0, "Warning", "Healthy"), Check = "Anonymous proxies", Result = iff(N > 0, Some(N, "activity", "activities"), "None"), Details = "");
Checks
""",
        )
    )
    b.add(
        wb.tabs(
            b,
            "tabs",
            "Tab",
            [
                ("unusual", "Unusual activity"),
                ("sharing", "External sharing"),
                ("apps", "OAuth applications"),
                ("files", "Files"),
                ("admin", "Administrator activity"),
                ("copilot", "Copilot"),
            ],
        )
    )

    b.add(
        wb.group(
            "unusual",
            [
                wb.table(
                    "unusual table",
                    CORE
                    + UNUSUAL
                    + """
Odd
| summarize Rank = min(Rank), N = count(), Kinds = make_set(What, 6), Reasons = make_set(Why, 4), Countries = make_set_if(CountryCode, isnotempty(CountryCode), 5), Apps = dcount(Application), First = min(Time), Last = max(Time) by Account, Department, JobTitle
| order by Rank asc, N desc
| project Level = case(Rank == 0, "Critical", Rank == 1, "High", Rank == 2, "Medium", "Low"), Account, JobTitle, Department, Kinds = strcat_array(Kinds, ", "), Reasons = strcat_array(set_difference(Reasons, dynamic([""])), ". "), Countries = strcat_array(Countries, ", "), N, First, Last
""",
                    [
                        level_icons(),
                        wb.fmt("Account", wb.TXT, width="28ch"),
                        wb.fmt("JobTitle", wb.TXT, width="18ch"),
                        wb.fmt("Department", wb.TXT, width="13ch"),
                        wb.fmt("Kinds", wb.TXT, width="58ch"),
                        wb.fmt("Reasons", wb.TXT, width="62ch"),
                        wb.fmt("Countries", wb.TXT, width="11ch"),
                        wb.fmt("N", wb.TXT, width="11ch"),
                        wb.fmt("First", wb.DATE, width="20ch"),
                        wb.fmt("Last", wb.DATE),
                    ],
                    labels={
                        "Level": "Priority",
                        "JobTitle": "Job title",
                        "Kinds": "Activities",
                        "Reasons": "Unusual attributes",
                        "N": "Activities, count",
                        "First": "First activity",
                        "Last": "Last activity",
                    },
                    title="Accounts with unusual activity. Select one for its activities.",
                    size=0,
                    excel=True,
                    rows=1000,
                    nodata="No unusual activity.",
                    nodata_style=3,
                    export=[("Account", "Account", "")],
                ),
                wb.table(
                    "unusual events",
                    CORE
                    + UNUSUAL
                    + """
Odd
| where Account == "{Account:escapejson}"
| order by Time desc
| project Level, Time, What, Object, Application, Why, IPAddress, CountryCode, ISP
""",
                    [
                        level_icons(),
                        wb.fmt("Time", wb.DATE, width="20ch"),
                        wb.fmt("What", wb.TXT, width="28ch"),
                        wb.fmt("Object", wb.TXT, width="30ch"),
                        wb.fmt("Application", wb.TXT, width="28ch"),
                        wb.fmt("Why", wb.TXT, width="60ch"),
                        wb.fmt("IPAddress", wb.TXT, width="17ch"),
                        wb.fmt("CountryCode", wb.TXT, width="9ch"),
                        wb.fmt("ISP", wb.TXT),
                    ],
                    labels={
                        "Level": "Priority",
                        "What": "Activity",
                        "Why": "Unusual attributes",
                        "IPAddress": "IP address",
                        "CountryCode": "Country",
                        "ISP": "Internet provider",
                    },
                    title="{Account}: unusual and sensitive activities",
                    size=0,
                    excel=True,
                    rows=1000,
                    visible=wb.when("Account", "", "isNotEqualTo"),
                ),
                entity("unusual link", "Account"),
                wb.world_map(
                    "unusual map",
                    CORE
                    + """
Events
| where isnotempty(CountryCode)
| summarize Count = count(), Rate = round(100.0 * countif(array_length(UncommonForUser) > 0) / count(), 1) by Country = CountryCode
""",
                    palette="greenRed",
                    hi=20,
                    title="Activities by country. Colour: share of unusual activities.",
                    size=0,
                    width=50,
                ),
                wb.chart(
                    "unusual chart",
                    CORE
                    + UNUSUAL
                    + """
Odd | summarize Activities = count() by bin(Time, {TimeRange:grain}), Level
""",
                    "barchart",
                    series=[("Critical", "redDark"), ("High", "redBright"), ("Medium", "orange"), ("Low", "gray")],
                    title="Unusual and sensitive activities",
                    size=0,
                    unit=17,
                    width=50,
                ),
            ],
            visible=wb.when("Tab", "unusual"),
        )
    )

    b.add(
        wb.group(
            "sharing",
            [
                wb.table(
                    "sharing table",
                    CORE
                    + SHARED
                    + """
Items
| order by Rank asc, Opened desc, Last desc
| project Level, Object, Way = strcat_array(set_difference(pack_array(iff(Links + Opened > 0, "Anyone link", ""), iff(array_length(Domains) > 0, "Guest", "")), dynamic([""])), ", "), Owner = coalesce(Owner, "Shared before this period"), Opened, Ips, Domains = strcat_array(Domains, ", "), First, Last, Key
""",
                    [
                        level_icons(),
                        wb.fmt("Object", wb.TXT, width="34ch"),
                        wb.fmt("Way", wb.TXT, width="20ch"),
                        wb.fmt("Owner", wb.TXT, width="28ch"),
                        wb.fmt("Opened", wb.HEAT, width="17ch", palette="redBright", lo=0),
                        wb.fmt("Ips", wb.TXT, width="13ch"),
                        wb.fmt("Domains", wb.TXT, width="30ch"),
                        wb.fmt("First", wb.DATE, width="20ch"),
                        wb.fmt("Last", wb.DATE),
                        wb.fmt("Key", wb.HIDDEN),
                    ],
                    labels={
                        "Level": "Priority",
                        "Object": "Item",
                        "Way": "Shared by",
                        "Owner": "Shared by account",
                        "Opened": "Opened by anyone",
                        "Ips": "IP addresses",
                        "Domains": "External domains",
                        "First": "First activity",
                        "Last": "Last activity",
                    },
                    title="Items shared outside the organization. Select one for its history.",
                    size=0,
                    excel=True,
                    rows=1000,
                    nodata="Nothing was shared outside the organization.",
                    nodata_style=3,
                    export=[("Key", "Shared", ""), ("Object", "SharedName", "")],
                ),
                wb.table(
                    "sharing events",
                    CORE
                    + SHARED
                    + """
Shares
| where Key == "{Shared:escapejson}"
| order by Time desc
| extend Act = replace_regex(Act, "([a-z])([A-Z])", @"\\1 \\2")
| project Time, Act = strcat(substring(Act, 0, 1), tolower(substring(Act, 1))), Account, With, IPAddress, CountryCode
""",
                    [
                        wb.fmt("Time", wb.DATE, width="20ch"),
                        wb.fmt("Act", wb.TXT, width="28ch"),
                        wb.fmt("Account", wb.TXT, width="30ch"),
                        wb.fmt("With", wb.TXT, width="36ch"),
                        wb.fmt("IPAddress", wb.TXT, width="17ch"),
                        wb.fmt("CountryCode", wb.TXT),
                    ],
                    labels={"Act": "Activity", "With": "Shared with", "IPAddress": "IP address", "CountryCode": "Country"},
                    title="{SharedName}: sharing history",
                    size=1,
                    excel=True,
                    visible=wb.when("Shared", "", "isNotEqualTo"),
                ),
                wb.graph(
                    "sharing graph",
                    CORE
                    + SHARED
                    + """
let Top = materialize(Items | order by Rank asc, Opened desc | take 25);
let Lines = materialize(union
    (Top | where isnotempty(Owner) | project Source = strcat("a:", Owner), Target = strcat("i:", Key), Label = "shared"),
    (Top | mv-expand Domain = Domains to typeof(string) | project Source = strcat("i:", Key), Target = strcat("d:", Domain), Label = "guest"),
    (Top | where Links + Opened > 0 | project Source = strcat("i:", Key), Target = "d:anyone", Label = iff(Opened > 0, strcat("opened ", Opened, " times"), "link"))
    | distinct Source, Target, Label);
let Dots = union (Lines | project Id = Source), (Lines | project Id = Target) | distinct Id
    | extend Key = substring(Id, 2)
    | lookup kind=leftouter (Top | project Key, Object) on Key
    | project Id, Name = case(Id == "d:anyone", "Anyone", Id startswith "i:", Object, Key), Kind = case(Id startswith "a:", "Account", Id startswith "i:", "Item", "External"), State = case(Id == "d:anyone", "Anyone", Id startswith "a:", "Account", Id startswith "i:", "Item", "Domain");
union Dots, Lines
""",
                    colour="State",
                    colour_kind="thresholds",
                    cases=[("Anyone", "redBright"), ("Domain", "orange"), ("Item", "blue"), ("Account", "green")],
                    edge_label="Label",
                    static=100,
                    orientation=3,
                    title="Who shared what with whom",
                    size=0,
                    width=50,
                    nodata="Nothing was shared outside the organization.",
                    nodata_style=3,
                ),
                wb.table(
                    "sharing domains",
                    CORE
                    + SHARED
                    + """
Shares
| where isnotempty(Out)
| summarize N = countif(Now), Before = countif(not(Now)), Items = dcountif(Key, Now), People = dcountif(Account, Now), Guests = dcountif(With, Now), Last = max(Time) by Out
| where N > 0
| order by iff(Before == 0, 0, 1) asc, N desc
| project State = case(Out matches regex PrivateMail, "Private mail", Before == 0, "New", "Known"), Out, Items, Guests, People, Before, Last
""",
                    [
                        wb.icons("State", [("Private mail", "4"), ("New", "Important")], default="success", width="15ch"),
                        wb.fmt("Out", wb.TXT, width="28ch"),
                        wb.fmt("Items", wb.BARUNDER, width="9ch", palette="blue", lo=0),
                        wb.fmt("Guests", wb.TXT, width="9ch"),
                        wb.fmt("People", wb.TXT, width="13ch"),
                        wb.fmt("Before", wb.TXT, width="17ch"),
                        wb.fmt("Last", wb.DATE),
                    ],
                    labels={"State": "Status", "Out": "External domain", "People": "Shared by", "Before": "Previous period", "Last": "Last activity"},
                    title="External domains",
                    size=0,
                    width=50,
                    excel=True,
                    nodata="No guests.",
                    nodata_style=3,
                ),
            ],
            visible=wb.when("Tab", "sharing"),
        )
    )

    b.add(
        wb.group(
            "apps",
            [
                wb.table(
                    "apps table",
                    CORE
                    + APPS
                    + """
Apps
| order by Rank asc, N desc
| project Level, Name, Why, Accounts = array_length(Accounts), Mail, Sent, Files, N, Scopes = replace_string(replace_regex(tostring(Scopes), @'[\\[\\]"]', ""), ",", ", "), By, Consented = TimeGenerated, Last,
    Next = case(Rank == 0, "Check the publisher. If unknown, revoke the consent and review the mailbox", Rank == 1, "Check the publisher and the permissions", Strong == 1, "Limit the permissions", ""), AppId
""",
                    [
                        level_icons(),
                        wb.fmt("Name", wb.TXT, width="26ch"),
                        wb.icons("Why", [("", "Blank")], default="Important", width="60ch"),
                        wb.fmt("Accounts", wb.TXT, width="10ch"),
                        wb.fmt("Mail", wb.HEAT, width="12ch", palette="orange", lo=0),
                        wb.fmt("Sent", wb.TXT, width="11ch"),
                        wb.fmt("Files", wb.TXT, width="8ch"),
                        wb.fmt("N", wb.BARUNDER, width="12ch", palette="blue", lo=0),
                        wb.fmt("Scopes", wb.TXT, width="42ch"),
                        wb.fmt("By", wb.TXT, width="26ch"),
                        wb.fmt("Consented", wb.DATE, width="20ch"),
                        wb.fmt("Last", wb.DATE, width="20ch"),
                        wb.fmt("Next", wb.TXT),
                    ],
                    labels={
                        "Level": "Priority",
                        "Name": "Application",
                        "AppId": "Application ID",
                        "Why": "Remarks",
                        "Mail": "Mail read",
                        "Sent": "Mail sent",
                        "N": "Activities",
                        "Scopes": "Permissions",
                        "By": "First consent by",
                        "Consented": "Consent",
                        "Last": "Last activity",
                        "Next": "Next step",
                    },
                    title="OAuth applications that act for users. Select one for its activity.",
                    size=0,
                    excel=True,
                    rows=1000,
                    nodata="No activity by OAuth applications.",
                    nodata_style=4,
                    export=[("AppId", "App", ""), ("Name", "AppName", "")],
                ),
                wb.group(
                    "app detail",
                    [
                        wb.chart(
                            "app chart",
                            CORE
                            + """
Events | where OAuthAppId == "{App:escapejson}" | summarize Activities = count() by bin(TimeGenerated, {TimeRange:grain}), ActionType
""",
                            "barchart",
                            title="{AppName}: activities",
                            size=1,
                            unit=17,
                            width=50,
                        ),
                        wb.table(
                            "app people",
                            CORE
                            + """
Events
| where OAuthAppId == "{App:escapejson}"
| invoke Named()
| summarize N = count(), Kinds = make_set(ActionType, 5), Ips = make_set(IPAddress, 3), Last = max(TimeGenerated) by Account, JobTitle
| order by N desc
| project Account, JobTitle, N, Kinds = strcat_array(Kinds, ", "), Ips = strcat_array(Ips, ", "), Last
""",
                            [
                                wb.fmt("Account", wb.TXT, width="28ch"),
                                wb.fmt("JobTitle", wb.TXT, width="18ch"),
                                wb.fmt("N", wb.BARUNDER, width="11ch", palette="blue", lo=0),
                                wb.fmt("Kinds", wb.TXT, width="26ch"),
                                wb.fmt("Ips", wb.TXT, width="18ch"),
                                wb.fmt("Last", wb.DATE),
                            ],
                            labels={"JobTitle": "Job title", "N": "Activities", "Kinds": "Activity types", "Ips": "IP addresses", "Last": "Last activity"},
                            title="{AppName}: accounts",
                            size=1,
                            width=50,
                            excel=True,
                            export=[("Account", "AppAccount", "")],
                        ),
                        entity("app link", "AppAccount"),
                    ],
                    visible=wb.when("App", "", "isNotEqualTo"),
                    border=True,
                    margin="8px 0",
                ),
            ],
            visible=wb.when("Tab", "apps"),
        )
    )

    b.add(
        wb.group(
            "files",
            [
                wb.table(
                    "files table",
                    CORE
                    + VOLUME
                    + """
Heavy
| order by Rank asc, Peak desc
| project Level, Account, JobTitle, Kind = case(Kind == "Label", "Sensitivity label changed or removed", strcat("Files ", tolower(Kind))), Day, Peak, Usual = round(Usual, 1), Times = iff(Usual > 0 and Kind != "Label", strcat(Thousands(tolong(round(Peak / Usual, 0))), " times the usual volume"), iff(Kind == "Label", "", "None in the previous period")), Length = Took(Last - First), Names = strcat_array(Names, ", "), Ips = strcat_array(Ips, ", ")
""",
                    [
                        level_icons(),
                        wb.fmt("Account", wb.TXT, width="28ch"),
                        wb.fmt("JobTitle", wb.TXT, width="18ch"),
                        wb.fmt("Kind", wb.TXT, width="34ch"),
                        wb.fmt("Day", wb.DATE, width="20ch"),
                        wb.fmt("Peak", wb.BARUNDER, width="12ch", palette="redBright", lo=0),
                        wb.fmt("Usual", wb.TXT, width="15ch"),
                        wb.fmt("Times", wb.TXT, width="28ch"),
                        wb.fmt("Length", wb.TXT, width="11ch"),
                        wb.fmt("Names", wb.TXT, width="70ch"),
                        wb.fmt("Ips", wb.TXT),
                    ],
                    labels={
                        "Level": "Priority",
                        "JobTitle": "Job title",
                        "Kind": "Activity",
                        "Day": "Highest day",
                        "Peak": "Files",
                        "Usual": "Usual per day",
                        "Times": "Comparison",
                        "Length": "Duration",
                        "Names": "Examples",
                        "Ips": "IP addresses",
                    },
                    title="Accounts above their usual volume, and changed sensitivity labels",
                    size=0,
                    excel=True,
                    rows=1000,
                    nodata="No account above its usual volume.",
                    nodata_style=3,
                    export=[("Account", "FileAccount", "")],
                ),
                entity("files link", "FileAccount"),
                wb.chart(
                    "files chart",
                    CORE
                    + """
Events
| where ActionType in ("FileDownloaded", "FileSyncDownloadedFull", "FileDeleted", "FileRecycled")
| summarize Files = count() by bin(TimeGenerated, {TimeRange:grain}), Kind = iff(ActionType has_any ("Downloaded", "FileDownloaded", "FileSyncDownloadedFull"), "Downloaded", "Deleted")
""",
                    "barchart",
                    series=[("Downloaded", "blue"), ("Deleted", "orange")],
                    title="Files downloaded and deleted",
                    size=0,
                    unit=17,
                ),
            ],
            visible=wb.when("Tab", "files"),
        )
    )

    b.add(
        wb.group(
            "admin",
            [
                wb.table(
                    "admin table",
                    CORE
                    + UNUSUAL
                    + """
Events
| where IsAdminOperation == true
| extend Act = trim_end(@"\\.", tolower(ActionType))
| lookup kind=leftouter Sensitive on Act
| invoke Named()
| extend New = toint(tostring(LastSeenForUser.ActionType)) < 0, Place = tostring(UncommonForUser) has_any ("ISP", "CountryCode")
| extend Rank = case(Weight == 3 and Place, 0, Weight == 3 and New == true, 1, Weight == 3 or New == true or Place, 2, 3)
| order by Rank asc, TimeGenerated desc
| project Level = case(Rank == 0, "Critical", Rank == 1, "High", Rank == 2, "Medium", "Low"), Time = TimeGenerated, What = coalesce(What, ActionType), Object = Item(ObjectName), Account, Roles, Application, Note = strcat_array(set_difference(pack_array(iff(New == true, "First time for this administrator", ""), iff(Place, "Unusual location", "")), dynamic([""])), ", "), IPAddress, CountryCode
""",
                    [
                        level_icons(),
                        wb.fmt("Time", wb.DATE, width="20ch"),
                        wb.fmt("What", wb.TXT, width="30ch"),
                        wb.fmt("Object", wb.TXT, width="34ch"),
                        wb.fmt("Account", wb.TXT, width="28ch"),
                        wb.fmt("Roles", wb.TXT, width="24ch"),
                        wb.fmt("Application", wb.TXT, width="28ch"),
                        wb.icons("Note", [("", "Blank")], default="Important", width="38ch"),
                        wb.fmt("IPAddress", wb.TXT, width="17ch"),
                        wb.fmt("CountryCode", wb.TXT),
                    ],
                    labels={
                        "Level": "Priority",
                        "What": "Activity",
                        "Account": "Administrator",
                        "Roles": "Entra roles",
                        "Note": "Remark",
                        "IPAddress": "IP address",
                        "CountryCode": "Country",
                    },
                    title="Administrator activity. Select one to open the account.",
                    size=0,
                    excel=True,
                    rows=1000,
                    nodata="No administrator activity.",
                    nodata_style=4,
                    export=[("Account", "Admin", "")],
                ),
                entity("admin link", "Admin"),
            ],
            visible=wb.when("Tab", "admin"),
        )
    )

    b.add(
        wb.group(
            "copilot",
            [
                wb.table(
                    "copilot hits",
                    CORE
                    + COPILOT
                    + """
union
    (Asks | where Jail | project Time, Kind = "In a prompt", Account, Host, Object = ""),
    (Opened | where Inject | project Time, Kind = "In a file or message", Account, Host, Object),
    (Opened | where Blocked | project Time, Kind = "Blocked by a policy", Account, Host, Object)
| order by Time desc
""",
                    [
                        wb.fmt("Time", wb.DATE, width="20ch"),
                        wb.icons("Kind", [("Blocked by a policy", "success")], default="4", width="26ch"),
                        wb.fmt("Account", wb.TXT, width="30ch"),
                        wb.fmt("Host", wb.TXT, width="14ch"),
                        wb.fmt("Object", wb.TXT),
                    ],
                    labels={"Kind": "Detection", "Host": "Used in", "Object": "File or message"},
                    title="Prompt injection and blocked access",
                    size=1,
                    excel=True,
                    nodata="No prompt injection or blocked access.",
                    nodata_style=3,
                ),
                wb.table(
                    "copilot files",
                    CORE
                    + COPILOT
                    + """
Opened
| where isnotempty(Object)
| summarize N = count(), People = dcount(Account), Who = make_set(Account, 4), Label = take_anyif(Label, isnotempty(Label)), Last = max(Time) by Object
| order by iff(isempty(Label), 1, 0) asc, N desc
| project Object, Label = coalesce(Label, "None"), N, People, Who = strcat_array(Who, ", "), Last
""",
                    [
                        wb.fmt("Object", wb.TXT, width="32ch"),
                        wb.icons("Label", [("None", "Blank")], default="Important", width="24ch"),
                        wb.fmt("N", wb.BARUNDER, width="10ch", palette="blue", lo=0),
                        wb.fmt("People", wb.TXT, width="10ch"),
                        wb.fmt("Who", wb.TXT, width="60ch"),
                        wb.fmt("Last", wb.DATE),
                    ],
                    labels={
                        "Object": "File",
                        "Label": "Sensitivity label",
                        "N": "Used",
                        "People": "Accounts",
                        "Who": "Accounts, examples",
                        "Last": "Last used",
                    },
                    title="Files that Copilot used in its answers",
                    size=0,
                    width=60,
                    excel=True,
                    rows=1000,
                    nodata="No Copilot interactions.",
                    nodata_style=4,
                ),
                wb.chart(
                    "copilot chart",
                    CORE
                    + COPILOT
                    + """
Asks | summarize Interactions = count() by bin(Time, {TimeRange:grain}), Host
""",
                    "barchart",
                    title="Copilot interactions by application",
                    size=0,
                    unit=17,
                    width=40,
                ),
                wb.table(
                    "copilot people",
                    CORE
                    + COPILOT
                    + """
Asks
| summarize N = count(), Labelled = countif(Labels > 0), Hosts = make_set(Host, 6), Last = max(Time) by Account, Department
| top 100 by N desc
| project Account, Department, N, Labelled, Hosts = strcat_array(Hosts, ", "), Last
""",
                    [
                        wb.fmt("Account", wb.TXT, width="30ch"),
                        wb.fmt("Department", wb.TXT, width="15ch"),
                        wb.fmt("N", wb.BARUNDER, width="14ch", palette="blue", lo=0),
                        wb.fmt("Labelled", wb.HEAT, width="22ch", palette="orange", lo=0),
                        wb.fmt("Hosts", wb.TXT, width="36ch"),
                        wb.fmt("Last", wb.DATE),
                    ],
                    labels={"N": "Interactions", "Labelled": "With a labelled file", "Hosts": "Used in", "Last": "Last interaction"},
                    title="Accounts that use Copilot most",
                    size=0,
                    excel=True,
                    nodata="No Copilot interactions.",
                    nodata_style=4,
                ),
            ],
            visible=wb.when("Tab", "copilot"),
        )
    )
    return b
