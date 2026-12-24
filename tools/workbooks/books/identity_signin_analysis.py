import data as w
import wb
from common import PRE, D, header, live, sample, summary

ABOUT = """
### Definitions
- **Interrupted**: an expected step in the sign-in flow, such as an MFA prompt or the "Stay signed in?" page. Interrupts are not counted as failures.
- **Blocked**: stopped by a Conditional Access policy or by security defaults.
- **Phishing-resistant**: passkey (FIDO2), Windows Hello for Business or certificate.
- **Password only**: a successful sign-in with a password and no second factor.
- **Projected impact**: successful sign-ins that a report-only policy would block or prompt if it were enabled.
- **Legacy authentication**: IMAP, POP, authenticated SMTP, Exchange ActiveSync and other clients that cannot do MFA.
- **New IP address**: not used by the application in the 14 days before the time range.

Methods are taken from **AuthenticationDetails**. Sign-ins satisfied by an existing token have no recorded method.
"""

READS = [
    ("SigninLogs", "Interactive sign-ins", "Microsoft Entra ID connector"),
    ("AADNonInteractiveUserSignInLogs", "Sign-ins by clients on behalf of the user", "Microsoft Entra ID connector"),
    ("AADServicePrincipalSignInLogs", "Workload identities", "Microsoft Entra ID connector"),
    ("IdentityInfo", "Entra roles of accounts", "Sentinel settings, UEBA"),
]

# Published sign-in error codes: code, group, reason, action.
CODES = [
    ("50140", "Interrupt", "Stay signed in prompt", "None"),
    ("50058", "Interrupt", "No session, silent sign-in not possible", "None"),
    ("50074", "Interrupt", "MFA required", "None"),
    ("50076", "Interrupt", "MFA required by policy or new location", "None"),
    ("50072", "Interrupt", "MFA registration required", "Confirm that the account completes registration"),
    ("50079", "Interrupt", "MFA registration required by policy or new location", "Confirm that the account completes registration"),
    ("50125", "Interrupt", "Password reset or registration prompt", "None"),
    ("50097", "Interrupt", "Device authentication required", "None"),
    ("50129", "Interrupt", "Device registration required", "Register the device"),
    ("50158", "Interrupt", "External MFA provider required", "None"),
    ("50199", "Interrupt", "User confirmation required", "None"),
    ("50078", "Interrupt", "MFA expired", "None"),
    ("50055", "Interrupt", "Password expired", "Password change prompt"),
    ("70043", "Interrupt", "Sign-in frequency reached", "None"),
    ("50126", "Credentials", "Invalid username or password", "Check for password spray if many accounts share an IP address"),
    ("50053", "Credentials", "Account locked or IP address blocked", "Check source IP addresses"),
    ("50034", "Credentials", "Account not found", "Check the username"),
    ("50144", "Credentials", "Active Directory password expired", "Reset the password"),
    ("50057", "Account", "Account disabled", "Remove the account from the application or device"),
    ("50020", "Account", "Guest account not in this tenant", "Invite the guest"),
    ("90072", "Account", "External account not in this tenant", "Invite the guest"),
    ("53011", "Account", "Blocked by risk in the home tenant", "Contact the home tenant"),
    ("500121", "MFA", "MFA prompt denied or not answered", "Contact the user if repeated"),
    ("53004", "MFA", "MFA registration blocked by risk", "Investigate the risk, then register from a trusted location"),
    ("53003", "Conditional Access", "Blocked by policy", "Review the policy in the Conditional Access tab"),
    ("53000", "Conditional Access", "Device not compliant", "Check device compliance in Intune"),
    ("53001", "Conditional Access", "Device not domain joined", "Use a joined device"),
    ("53002", "Conditional Access", "Client app not approved", "Use an approved client app"),
    ("50131", "Conditional Access", "Conditional Access error", "Open the sign-in log entry"),
    ("530032", "Conditional Access", "Blocked by tenant security policy", "Review the security policies"),
    ("530035", "Conditional Access", "Blocked by security defaults", "Use modern authentication"),
    ("50105", "Application", "User not assigned to the application", "Assign the user or group"),
    ("65001", "Application", "Consent missing", "Grant consent"),
    ("65004", "Application", "Consent declined by the user", "Grant admin consent if approved"),
    ("90094", "Application", "Admin consent required", "Review the consent request"),
    ("90095", "Application", "Admin consent requested", "Review the consent request"),
    ("700016", "Application", "Application not found in the tenant", "Check the application ID"),
    ("500011", "Application", "Resource not found in the tenant", "Check the resource or grant consent"),
    ("50196", "Application", "Client loop", "Fix token caching in the application"),
    ("7000222", "Application", "Client secret expired", "Rotate the secret or use a managed identity"),
    ("7000215", "Application", "Client secret invalid", "Update the secret in the application"),
    ("7000112", "Application", "Application disabled", "Enable or remove the application"),
    ("700027", "Application", "Certificate or assertion invalid", "Check the certificate of the application"),
    ("500133", "Application", "Assertion expired", "Check the clock and token lifetime"),
    ("50173", "Session", "Token revoked after a password change", "Sign in again"),
    ("50132", "Session", "Session revoked", "Sign in again"),
    ("50133", "Session", "Session revoked", "Sign in again"),
    ("70008", "Session", "Refresh token expired", "Sign in again"),
    ("700082", "Session", "Refresh token expired by inactivity", "Sign in again"),
    ("700084", "Session", "Token lifetime reached", "Sign in again"),
    ("81010", "Session", "Seamless SSO ticket invalid", "Sign in again"),
]

CORE = (
    PRE
    + """
let Start = datetime({TimeRange:startISO});
let End = datetime({TimeRange:endISO});
let Codes = datatable(Code:string, Group:string, Reason:string, Action:string)[
"""
    + ",\n".join(f'    "{c}", "{g}", "{r}", "{a}"' for c, g, r, a in CODES)
    + """];
let Signins = union isfuzzy=true
    (SigninLogs
        | where TimeGenerated between (Start .. End)
        | project TimeGenerated, User = tolower(UserPrincipalName), UserType, IPAddress, Country = Location, App = AppDisplayName, Client = ClientAppUsed, Code = ResultType, Risk = RiskLevelDuringSignIn, RiskState, Detections = RiskEventTypes_V2, Factor = AuthenticationRequirement, Steps = AuthenticationDetails, CaStatus = ConditionalAccessStatus, Policies = ConditionalAccessPolicies, Description = ResultDescription),
    (AADNonInteractiveUserSignInLogs
        | where "{Kinds}" == "all" and TimeGenerated between (Start .. End)
        | project TimeGenerated, User = tolower(UserPrincipalName), UserType, IPAddress, Country = Location, App = AppDisplayName, Client = ClientAppUsed, Code = ResultType, Risk = RiskLevelDuringSignIn, RiskState, Detections = RiskEventTypes_V2, Factor = AuthenticationRequirement, Steps = AuthenticationDetails, CaStatus = ConditionalAccessStatus, Policies = todynamic(ConditionalAccessPolicies), Description = ResultDescription)
    | lookup kind=leftouter Codes on Code
    | extend Group = case(Code == "0", "Success", isempty(Group), "Other", Group), Reason = case(Code == "0", "", isempty(Reason), coalesce(Description, "Other error"), Reason)
    | extend Outcome = case(Code == "0", "Success", Group == "Interrupt", "Interrupted", Group == "Conditional Access", "Blocked", "Failed");
let Roles = IdentityInfo
    | where TimeGenerated > T0 - 21d
    | summarize arg_max(TimeGenerated, AssignedRoles) by User = tolower(AccountUPN)
    | where array_length(AssignedRoles) > 0
    | project User, Roles = strcat_array(AssignedRoles, ", ");
let Legacy = Signins | where isnotempty(Client) and Client !in~ ("Browser", "Mobile Apps and Desktop clients", "Modern clients");
"""
)

METHODS = """
let Strength = (n:long) { tostring(dynamic(["", "Password only", "SMS or voice call", "Authenticator app or code", "Passwordless phone sign-in", "Phishing-resistant"])[n]) };
let Methods = Signins
    | where Code == "0"
    | extend Key = strcat(User, TimeGenerated, App)
    | mv-expand Step = todynamic(Steps)
    | where tobool(Step.succeeded)
    | extend Method = tostring(Step.authenticationMethod)
    | where Method !in ("", "Previously satisfied")
    | extend Level = case(Method has_any ("FIDO2", "Passkey", "Windows Hello", "X.509", "Certificate"), 5, Method has "Passwordless", 4, Method has_any ("Mobile app", "OATH", "Authenticator", "Temporary Access Pass"), 3, Method has_any ("Text message", "SMS", "Phone call", "Voice"), 2, Method has "Password", 1, 3)
    | summarize Level = max(Level), Used = make_set(Method, 5) by Key, User, UserType, App, Factor, TimeGenerated;
let Accounts = materialize(Methods
    | summarize Signins = count(), Weakest = min(Level), Strongest = max(Level), PasswordOnly = countif(Level == 1), Sets = make_set(Used, 10), Apps = make_set_if(App, Level == 1, 4), Last = max(TimeGenerated) by User, UserType
    | join kind=leftouter Roles on User
    | extend Roles = coalesce(Roles, ""));
"""

POLICIES = """
let Results = Signins
    | mv-expand Policy = Policies
    | project TimeGenerated, User, App, Client, Country, Code, Name = tostring(Policy.displayName), Result = tostring(Policy.result), Grant = strcat_array(Policy.enforcedGrantControls, ", ");
let Planned = materialize(Results
    | where Result startswith "reportOnly" and Code == "0"
    | summarize Evaluated = count(), Matched = countif(Result != "reportOnlyNotApplied"), Blocked = countif(Result == "reportOnlyFailure"), BlockedAccounts = dcountif(User, Result == "reportOnlyFailure"), Prompted = dcountif(User, Result == "reportOnlyInterrupted"), Passed = dcountif(User, Result == "reportOnlySuccess"), Grant = take_any(Grant) by Name
    | extend Impact = case(BlockedAccounts > 0, "Blocks accounts", Prompted > 0, "Prompts accounts", Matched > 0, "No impact", "No matching sign-ins"));
"""

WORKLOADS = """
let Workloads = materialize(AADServicePrincipalSignInLogs
    | where TimeGenerated between (Start - 14d .. End)
    | extend Now = TimeGenerated >= Start
    | summarize Signins = countif(Now), Failed = countif(Now and ResultType != "0"), LastGood = maxif(TimeGenerated, ResultType == "0"), Before = make_set_if(IPAddress, not(Now) and ResultType == "0", 200), Current = make_set_if(IPAddress, Now and ResultType == "0", 100), Resources = make_set_if(ResourceDisplayName, Now, 5), Credentials = make_set_if(ClientCredentialType, isnotempty(ClientCredentialType), 3), (Last, Code) = arg_max(TimeGenerated, ResultType) by Name = ServicePrincipalName, AppId
    | where Signins > 0
    | lookup kind=leftouter Codes on Code
    | extend New = iff(array_length(Before) > 0, set_difference(Current, Before), dynamic([]))
    | extend State = case(Code != "0", "Failing", array_length(New) > 0, "New IP address", "Healthy"));
"""

OUTCOMES = [("Success", "green"), ("Interrupted", "lightBlue"), ("Blocked", "orange"), ("Failed", "redBright")]


def build():
    b = wb.Book("Identity and sign-in analysis")
    header(
        b,
        "Identity and sign-in analysis",
        "Authentication methods, Conditional Access impact, failures, legacy authentication, workload identities and risk.",
        (7 * D, [D, 3 * D, 7 * D, 14 * D, 30 * D]),
        ABOUT,
        READS,
        live(["SigninLogs", "AADNonInteractiveUserSignInLogs", "AADServicePrincipalSignInLogs", "IdentityInfo"]),
        sample(w.NAMES, w.PEOPLE, w.SIGNINS.replace("let SigninLogs =", "let PlainSignins ="), w.SIGNIN_DETAIL),
        extra=[
            wb.p_static(
                b,
                "Kinds",
                "Sign-ins",
                [("interactive", "Interactive"), ("all", "Interactive and non-interactive")],
                "interactive",
                desc="Non-interactive logs are large. Include them to find legacy authentication and policy gaps of clients.",
            )
        ],
        after=[wb.p_book(b, "EntityBook", "Entity investigation")],
    )

    b.add(
        summary(
            "summary",
            CORE
            + METHODS
            + POLICIES
            + WORKLOADS
            + """
let Totals = toscalar(Signins | summarize bag_pack("N", count(), "Ok", countif(Outcome == "Success"), "Step", countif(Outcome == "Interrupted"), "Users", dcount(User), "Guests", dcountif(User, UserType =~ "Guest"), "Open", countif(Outcome == "Success" and CaStatus =~ "notApplied" and App != "Windows Sign In")));
let Checks = union
    (print N = tolong(Totals.N), Ok = tolong(Totals.Ok), Step = tolong(Totals.Step) | project O = 1, State = "Info", Check = "Sign-ins", Result = iff(N == 0, "No records", strcat(Thousands(N), ", ", toint(100.0 * Ok / max_of(N - Step, 1)), "% successful")), Details = strcat(Some(tolong(Totals.Users), "account", "accounts"), ", ", Some(tolong(Totals.Guests), "guest", "guests"))),
    (Accounts | summarize N = count(), Weak = countif(PasswordOnly > 0), Admins = countif(PasswordOnly > 0 and isnotempty(Roles)), L = make_list_if(User, PasswordOnly > 0 and isnotempty(Roles), 4) | where N > 0
        | project O = 2, State = case(Admins > 0, "Critical", Weak > 0, "Warning", "Healthy"), Check = "Password-only sign-ins", Result = strcat(Weak, " of ", Some(N, "account", "accounts")), Details = iff(Admins > 0, strcat("With Entra roles: ", strcat_array(L, ", ")), "")),
    (Accounts | summarize N = count(), Strong = countif(Weakest == 5) | where N > 0
        | project O = 3, State = "Info", Check = "Phishing-resistant only", Result = strcat(Strong, " of ", Some(N, "account", "accounts")), Details = "Passkey, Windows Hello for Business or certificate in every sign-in"),
    (print Open = tolong(Totals.Open), Ok = tolong(Totals.Ok) | where Ok > 0
        | project O = 4, State = case(100.0 * Open / Ok > 20, "Warning", "Info"), Check = "No Conditional Access policy", Result = strcat(round(100.0 * Open / Ok, 1), "% of successful sign-ins"), Details = strcat(Thousands(Open), " sign-ins")),
    (Planned | summarize N = count(), Ready = make_list_if(Name, Impact == "No impact", 3), Hard = countif(Impact == "Blocks accounts") | where N > 0
        | project O = 5, State = "Info", Check = "Report-only policies", Result = strcat(N, ", ", Hard, " would block accounts"), Details = iff(array_length(Ready) > 0, strcat("No impact: ", strcat_array(Ready, ", ")), "")),
    (Legacy | summarize N = dcountif(User, Code == "0"), Tried = dcount(User), L = make_set_if(User, Code == "0", 4)
        | project O = 6, State = case(N > 0, "Warning", "Healthy"), Check = "Legacy authentication", Result = iff(N == 0, "No successful sign-ins", strcat(Some(N, "account", "accounts"), " successful")), Details = strcat_array(L, ", ")),
    (Workloads | summarize N = count(), Bad = countif(State == "Failing"), Moved = countif(State == "New IP address"), L = make_list_if(strcat(Name, " (", iff(State == "Failing", coalesce(Reason, Code), strcat("new IP address ", tostring(New[0]))), ")"), State != "Healthy", 4) | where N > 0
        | project O = 7, State = case(Moved > 0, "Critical", Bad > 0, "Warning", "Healthy"), Check = "Workload identities", Result = strcat(Bad, " failing, ", Moved, " with a new IP address"), Details = strcat_array(L, ", ")),
    (Signins | where Risk in ("medium", "high") | summarize N = count(), Users = dcount(User), In = make_set_if(User, Code == "0" and RiskState !in~ ("remediated", "dismissed", "confirmedSafe"), 4)
        | project O = 8, State = case(array_length(In) > 0, "Critical", N > 0, "Warning", "Healthy"), Check = "Medium and high risk", Result = iff(N == 0, "None", strcat(Some(N, "sign-in", "sign-ins"), ", ", Some(Users, "account", "accounts"))), Details = iff(array_length(In) > 0, strcat("Successful, risk open: ", strcat_array(In, ", ")), ""));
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
                ("overview", "Sign-ins"),
                ("methods", "Authentication methods"),
                ("policies", "Conditional Access"),
                ("failures", "Failures"),
                ("legacy", "Legacy authentication"),
                ("apps", "Workload identities"),
                ("risk", "Risk"),
            ],
        )
    )

    b.add(
        wb.group(
            "overview",
            [
                wb.chart(
                    "overview chart",
                    CORE
                    + """
let Step = case(End - Start <= 3d, 1h, End - Start <= 14d, 6h, 1d);
Signins | summarize ["Sign-ins"] = count() by Time = bin(TimeGenerated, Step), Outcome
""",
                    "barchart",
                    series=OUTCOMES,
                    title="Sign-ins by outcome",
                    size=0,
                    unit=17,
                    width=50,
                    nodata="No sign-ins in the selected time range.",
                ),
                wb.world_map(
                    "overview map",
                    CORE
                    + """
Signins
| where isnotempty(Country) and Outcome != "Interrupted"
| summarize Count = count(), Failed = countif(Outcome != "Success") by Country
| extend Rate = round(100.0 * Failed / Count, 0)
""",
                    place="Country",
                    size_by="Count",
                    colour_by="Rate",
                    title="Sign-ins by country. Colour: failure rate.",
                    size=0,
                    width=50,
                    nodata="No sign-ins with a location.",
                ),
                wb.table(
                    "overview countries",
                    CORE
                    + """
let Known = toscalar(SigninLogs | where TimeGenerated between (Start - 14d .. Start) and ResultType == "0" | summarize make_set(Location, 250));
Signins
| where Outcome != "Interrupted"
| summarize Count = count(), Success = countif(Outcome == "Success"), Accounts = dcount(User), In = dcountif(User, Outcome == "Success"), Who = make_set_if(User, Outcome == "Success", 4) by Country = iff(isempty(Country), "Unknown", Country)
| extend New = iff(Success > 0 and array_length(Known) > 0 and not(set_has_element(Known, Country)), "New", "")
| order by New desc, Count desc
| project Country, New, Count, Rate = round(100.0 * Success / Count, 0), Accounts, In, Who = iff(In <= 4, strcat_array(Who, ", "), "")
""",
                    [
                        wb.fmt("Country", wb.TXT, width="12ch"),
                        wb.icons("New", [("New", "Important")], default="Blank", width="12ch"),
                        wb.fmt("Count", wb.BARUNDER, width="12ch", palette="blue", lo=0),
                        wb.fmt("Rate", wb.HEAT, width="14ch", palette="redGreen", lo=0, hi=100, unit=1, decimals=0),
                        wb.fmt("Accounts", wb.TXT, width="12ch"),
                        wb.fmt("In", wb.TXT, width="14ch"),
                        wb.fmt("Who", wb.TXT),
                    ],
                    labels={"New": "New, 14 days", "Count": "Sign-ins", "Rate": "Success rate", "In": "Successful", "Who": "Successful accounts"},
                    title="Countries",
                    size=0,
                    excel=True,
                    width=50,
                ),
                wb.table(
                    "overview apps",
                    CORE
                    + """
let Step = max_of((End - Start) / 24, 1h);
Signins
| summarize Count = count(), Success = countif(Outcome == "Success"), Interrupted = countif(Outcome == "Interrupted"), Blocked = countif(Outcome == "Blocked"), Failed = countif(Outcome == "Failed"), Accounts = dcount(User) by App
| join kind=leftouter (Signins | make-series Trend = count() default=0 on TimeGenerated from Start to End step Step by App) on App
| order by Count desc
| project App, Count, Trend, Accounts, Rate = round(100.0 * Success / max_of(Count - Interrupted, 1), 0), Blocked, Failed
""",
                    [
                        wb.fmt("App", wb.TXT, width="38ch"),
                        wb.fmt("Count", wb.BARUNDER, width="12ch", palette="blue", lo=0),
                        wb.fmt("Trend", wb.SPARKAREA, width="18ch", palette="blue", lo=0),
                        wb.fmt("Accounts", wb.TXT, width="11ch"),
                        wb.fmt("Rate", wb.HEAT, width="14ch", palette="redGreen", lo=0, hi=100, unit=1, decimals=0),
                        wb.fmt("Blocked", wb.TXT, width="10ch"),
                        wb.fmt("Failed", wb.TXT),
                    ],
                    labels={"App": "Application", "Count": "Sign-ins", "Rate": "Success rate"},
                    title="Applications",
                    size=0,
                    excel=True,
                    width=50,
                ),
            ],
            visible=wb.when("Tab", "overview"),
        )
    )

    b.add(
        wb.group(
            "methods",
            [
                wb.table(
                    "methods strength",
                    CORE
                    + METHODS
                    + """
Accounts
| summarize Count = count(), Admins = countif(isnotempty(Roles)) by Level = Weakest
| order by Level asc
| project Level = tostring(Level), Weakest = Strength(Level), Count, Admins
""",
                    [
                        wb.fmt("Level", wb.HIDDEN),
                        wb.icons(
                            "Weakest", [("Password only", "4"), ("SMS or voice call", "2"), ("Phishing-resistant", "success")], default="info", width="32ch"
                        ),
                        wb.fmt("Count", wb.BARUNDER, width="13ch", palette="blue", lo=0),
                        wb.fmt("Admins", wb.HEAT, palette="orange", lo=0),
                    ],
                    labels={"Weakest": "Weakest method used", "Count": "Accounts", "Admins": "With Entra roles"},
                    title="Accounts by weakest method",
                    size=1,
                    width=38,
                    filter_=False,
                    export=[("Level", "Level", "")],
                    nodata="No sign-ins with a recorded method.",
                ),
                wb.table(
                    "methods accounts",
                    CORE
                    + METHODS
                    + """
Accounts
| where "{Level}" == "" or tostring(Weakest) == "{Level}"
| order by isnotempty(Roles) desc, Weakest asc, PasswordOnly desc, User asc
| project Weakest = Strength(Weakest), User, Roles, PasswordOnly, Strongest = Strength(Strongest), Apps = strcat_array(Apps, ", "), Signins, Last
""",
                    [
                        wb.icons(
                            "Weakest", [("Password only", "4"), ("SMS or voice call", "2"), ("Phishing-resistant", "success")], default="info", width="30ch"
                        ),
                        wb.fmt("User", wb.TXT, width="36ch"),
                        wb.fmt("Roles", wb.TXT, width="28ch"),
                        wb.fmt("PasswordOnly", wb.BARUNDER, width="15ch", palette="redBright", lo=0),
                        wb.fmt("Strongest", wb.TXT, width="26ch"),
                        wb.fmt("Apps", wb.TXT, width="44ch"),
                        wb.fmt("Signins", wb.TXT, width="10ch"),
                        wb.fmt("Last", wb.DATE),
                    ],
                    labels={
                        "Weakest": "Weakest method",
                        "User": "Account",
                        "Roles": "Entra roles",
                        "PasswordOnly": "Password only",
                        "Strongest": "Strongest method",
                        "Apps": "Applications with password only",
                        "Signins": "Sign-ins",
                        "Last": "Last sign-in",
                    },
                    title="Accounts, weakest method first",
                    size=0,
                    width=62,
                    excel=True,
                    rows=1000,
                    export=[("User", "Account", "")],
                ),
                wb.chart(
                    "methods chart",
                    CORE
                    + METHODS
                    + """
Methods | summarize ["Sign-ins"] = count() by Day = bin(TimeGenerated, 1d), Method = Strength(Level)
""",
                    "barchart",
                    series=[
                        ("Password only", "redBright"),
                        ("SMS or voice call", "orange"),
                        ("Authenticator app or code", "blue"),
                        ("Passwordless phone sign-in", "turquoise"),
                        ("Phishing-resistant", "green"),
                    ],
                    title="Successful sign-ins by method",
                    size=1,
                    unit=17,
                ),
            ],
            visible=wb.when("Tab", "methods"),
        )
    )

    b.add(
        wb.group(
            "policies",
            [
                wb.table(
                    "policies planned",
                    CORE
                    + POLICIES
                    + """
Planned
| extend Order = case(Impact == "No impact", 1, Impact == "Prompts accounts", 2, Impact == "Blocks accounts", 3, 4)
| order by Order asc, BlockedAccounts asc
| project Impact, Name, Grant, BlockedAccounts, Blocked, Prompted, Passed, Evaluated
""",
                    [
                        wb.icons(
                            "Impact", [("No impact", "success"), ("Prompts accounts", "Important"), ("Blocks accounts", "4")], default="disabled", width="24ch"
                        ),
                        wb.fmt("Name", wb.TXT, width="48ch"),
                        wb.fmt("Grant", wb.TXT, width="26ch"),
                        wb.fmt("BlockedAccounts", wb.BARUNDER, width="17ch", palette="redBright", lo=0),
                        wb.fmt("Blocked", wb.TXT, width="17ch"),
                        wb.fmt("Prompted", wb.BARUNDER, width="18ch", palette="orange", lo=0),
                        wb.fmt("Passed", wb.TXT, width="16ch"),
                        wb.fmt("Evaluated", wb.TXT),
                    ],
                    labels={
                        "Impact": "Projected impact",
                        "Name": "Policy",
                        "Grant": "Controls",
                        "BlockedAccounts": "Accounts blocked",
                        "Blocked": "Sign-ins blocked",
                        "Prompted": "Accounts prompted",
                        "Passed": "Accounts passed",
                        "Evaluated": "Sign-ins evaluated",
                    },
                    title="Report-only policies: impact if enabled",
                    size=1,
                    export=[("Name", "Policy", "")],
                    excel=True,
                    filter_=False,
                    nodata="No report-only policies in the sign-in log.",
                    nodata_style=4,
                ),
                wb.table(
                    "policies affected",
                    CORE
                    + POLICIES
                    + """
Results
| where Name == "{Policy:escapejson}" and Result in ("reportOnlyFailure", "reportOnlyInterrupted") and Code == "0"
| summarize Signins = count(), Apps = make_set(App, 5), Clients = make_set(Client, 4), Countries = make_set(Country, 5), Last = max(TimeGenerated) by User, Effect = iff(Result == "reportOnlyFailure", "Blocked", "Prompted")
| join kind=leftouter Roles on User
| order by Effect asc, Signins desc
| project Effect, User, Roles = coalesce(Roles, ""), Signins, Apps = strcat_array(Apps, ", "), Clients = strcat_array(Clients, ", "), Countries = strcat_array(Countries, ", "), Last
""",
                    [
                        wb.icons("Effect", [("Blocked", "4")], default="Important", width="14ch"),
                        wb.fmt("User", wb.TXT, width="38ch"),
                        wb.fmt("Roles", wb.TXT, width="26ch"),
                        wb.fmt("Signins", wb.BARUNDER, width="11ch", palette="blue", lo=0),
                        wb.fmt("Apps", wb.TXT, width="46ch"),
                        wb.fmt("Clients", wb.TXT, width="30ch"),
                        wb.fmt("Countries", wb.TXT, width="12ch"),
                        wb.fmt("Last", wb.DATE),
                    ],
                    labels={"User": "Account", "Roles": "Entra roles", "Signins": "Sign-ins", "Apps": "Applications", "Last": "Last sign-in"},
                    title="Accounts affected by {Policy}",
                    size=0,
                    excel=True,
                    rows=1000,
                    visible=wb.when("Policy", "", "isNotEqualTo"),
                    nodata="No accounts affected in the selected time range.",
                    nodata_style=3,
                    export=[("User", "Account", "")],
                ),
                wb.table(
                    "policies active",
                    CORE
                    + POLICIES
                    + """
Results
| where Result in ("success", "failure", "notApplied")
| summarize Applied = countif(Result != "notApplied"), Stopped = countif(Result == "failure"), Accounts = dcountif(User, Result == "failure"), Skipped = countif(Result == "notApplied"), Grant = take_any(Grant) by Name
| order by Applied desc
| project Name, Grant, Applied, Share = round(100.0 * Applied / (Applied + Skipped), 0), Stopped, Accounts
""",
                    [
                        wb.fmt("Name", wb.TXT, width="44ch"),
                        wb.fmt("Grant", wb.TXT, width="24ch"),
                        wb.fmt("Applied", wb.BARUNDER, width="12ch", palette="blue", lo=0),
                        wb.fmt("Share", wb.HEAT, width="14ch", palette="blue", lo=0, hi=100, unit=1, decimals=0),
                        wb.fmt("Stopped", wb.TXT, width="15ch"),
                        wb.fmt("Accounts", wb.TXT),
                    ],
                    labels={"Name": "Policy", "Grant": "Controls", "Share": "Of sign-ins", "Stopped": "Not satisfied"},
                    title="Enabled policies",
                    size=1,
                    width=50,
                    filter_=False,
                    nodata="No enabled policies in the sign-in log.",
                    nodata_style=4,
                ),
                wb.table(
                    "policies gaps",
                    CORE
                    + """
Signins
| where Code == "0" and CaStatus =~ "notApplied" and App != "Windows Sign In"
| summarize Signins = count(), Accounts = dcount(User), Who = make_set(User, 4), Last = max(TimeGenerated) by App, Client
| order by Accounts desc, Signins desc
| project App, Client, Accounts, Signins, Who = iff(Accounts <= 4, strcat_array(Who, ", "), "")
""",
                    [
                        wb.fmt("App", wb.TXT, width="36ch"),
                        wb.fmt("Client", wb.TXT, width="26ch"),
                        wb.fmt("Accounts", wb.BARUNDER, width="12ch", palette="orange", lo=0),
                        wb.fmt("Signins", wb.TXT, width="11ch"),
                        wb.fmt("Who", wb.TXT),
                    ],
                    labels={"App": "Application", "Client": "Client app", "Signins": "Sign-ins", "Who": "Accounts (up to 4)"},
                    title="Successful sign-ins without a policy",
                    size=1,
                    width=50,
                    excel=True,
                    nodata="All successful sign-ins had a policy applied.",
                    nodata_style=3,
                ),
            ],
            visible=wb.when("Tab", "policies"),
        )
    )

    b.add(
        wb.group(
            "failures",
            [
                wb.table(
                    "failures apps",
                    CORE
                    + """
let Previous = SigninLogs
    | where TimeGenerated between (Start - (End - Start) .. Start)
    | lookup kind=leftouter Codes on $left.ResultType == $right.Code
    | where ResultType != "0" and Group != "Interrupt"
    | summarize Before = count() by App = AppDisplayName;
Signins
| where Outcome != "Interrupted"
| summarize Failed = countif(Outcome != "Success"), All = count(), Accounts = dcountif(User, Outcome != "Success"), Newest = maxif(TimeGenerated, Outcome != "Success") by App
| where Failed > 0
| join kind=leftouter Previous on App
| extend Change = Failed - coalesce(Before, 0)
| order by Failed desc
| project App, Failed, Rate = round(100.0 * Failed / All, 0), Accounts, Change, Newest
""",
                    [
                        wb.fmt("App", wb.TXT, width="34ch"),
                        wb.fmt("Failed", wb.BARUNDER, width="11ch", palette="redBright", lo=0),
                        wb.fmt("Rate", wb.HEAT, width="14ch", palette="greenRed", lo=0, hi=60, unit=1, decimals=0),
                        wb.fmt("Accounts", wb.TXT, width="11ch"),
                        wb.icons("Change", [(">", "0", "trendup"), ("<", "0", "trenddown")], default="right", width="12ch"),
                        wb.fmt("Newest", wb.DATE),
                    ],
                    labels={"App": "Application", "Rate": "Failure rate", "Change": "Change", "Newest": "Last failure"},
                    title="Applications by failed sign-ins",
                    size=0,
                    width=42,
                    export=[("App", "App", "")],
                    nodata="No failed sign-ins.",
                    nodata_style=3,
                ),
                wb.table(
                    "failures reasons",
                    CORE
                    + """
Signins
| where Outcome in ("Failed", "Blocked") and ("{App:escapejson}" == "" or App == "{App:escapejson}")
| summarize Count = count(), Accounts = dcount(User), Addresses = dcount(IPAddress), First = min(TimeGenerated), Last = max(TimeGenerated) by Group, Reason, Code, Action
| order by Count desc
| project Group, Reason, Count, Accounts, Addresses, Action, Code, First, Last
""",
                    [
                        wb.fmt("Group", wb.TXT, width="20ch"),
                        wb.fmt("Reason", wb.TXT, width="40ch"),
                        wb.fmt("Count", wb.BARUNDER, width="11ch", palette="redBright", lo=0),
                        wb.fmt("Accounts", wb.TXT, width="11ch"),
                        wb.fmt("Addresses", wb.TXT, width="14ch"),
                        wb.fmt("Action", wb.TXT, width="54ch"),
                        wb.fmt("Code", wb.TXT, width="10ch"),
                        wb.fmt("First", wb.DATE, width="20ch"),
                        wb.fmt("Last", wb.DATE),
                    ],
                    labels={"Group": "Category", "Count": "Sign-ins", "Addresses": "IP addresses", "Code": "Error code"},
                    title="Failure reasons",
                    size=0,
                    width=58,
                    excel=True,
                    export=[("Code", "Code", "")],
                    nodata="No failed sign-ins.",
                    nodata_style=3,
                ),
                wb.table(
                    "failures accounts",
                    CORE
                    + """
Signins
| where Code == "{Code}" and ("{App:escapejson}" == "" or App == "{App:escapejson}")
| summarize Count = count(), Apps = make_set(App, 4), Addresses = make_set(IPAddress, 5), Countries = make_set(Country, 5), Last = max(TimeGenerated) by User
| order by Count desc
| project User, Count, Apps = strcat_array(Apps, ", "), Addresses = strcat_array(Addresses, ", "), Countries = strcat_array(Countries, ", "), Last
""",
                    [
                        wb.fmt("User", wb.TXT, width="38ch"),
                        wb.fmt("Count", wb.BARUNDER, width="11ch", palette="redBright", lo=0),
                        wb.fmt("Apps", wb.TXT, width="46ch"),
                        wb.fmt("Addresses", wb.TXT, width="40ch"),
                        wb.fmt("Countries", wb.TXT, width="12ch"),
                        wb.fmt("Last", wb.DATE),
                    ],
                    labels={"User": "Account", "Count": "Sign-ins", "Apps": "Applications", "Addresses": "IP addresses", "Last": "Last failure"},
                    title="Accounts with error {Code}",
                    size=0,
                    excel=True,
                    rows=1000,
                    visible=wb.when("Code", "", "isNotEqualTo"),
                    export=[("User", "Account", "")],
                ),
            ],
            visible=wb.when("Tab", "failures"),
        )
    )

    b.add(
        wb.group(
            "legacy",
            [
                wb.table(
                    "legacy table",
                    CORE
                    + """
Legacy
| summarize Success = countif(Code == "0"), Failed = countif(Code != "0"), Apps = make_set(App, 4), Countries = make_set(Country, 5), Addresses = dcount(IPAddress), LastGood = maxif(TimeGenerated, Code == "0"), Last = max(TimeGenerated) by User, Client
| extend State = iff(Success > 0, "In use", "Failed only")
| order by State desc, Success desc, Failed desc
| project State, User, Client, Success, Failed, Apps = strcat_array(Apps, ", "), Countries = strcat_array(Countries, ", "), Addresses, LastGood
""",
                    [
                        wb.icons("State", [("In use", "4")], default="disabled", width="15ch"),
                        wb.fmt("User", wb.TXT, width="38ch"),
                        wb.fmt("Client", wb.TXT, width="26ch"),
                        wb.fmt("Success", wb.BARUNDER, width="13ch", palette="orange", lo=0),
                        wb.fmt("Failed", wb.TXT, width="10ch"),
                        wb.fmt("Apps", wb.TXT, width="38ch"),
                        wb.fmt("Countries", wb.TXT, width="12ch"),
                        wb.fmt("Addresses", wb.TXT, width="14ch"),
                        wb.fmt("LastGood", wb.DATE),
                    ],
                    labels={
                        "State": "Status",
                        "User": "Account",
                        "Client": "Protocol",
                        "Success": "Successful",
                        "Apps": "Applications",
                        "Addresses": "IP addresses",
                        "LastGood": "Last successful",
                    },
                    title="Accounts using legacy authentication",
                    size=0,
                    excel=True,
                    width=65,
                    rows=1000,
                    export=[("User", "Account", "")],
                    nodata="No legacy authentication in the selected time range.",
                    nodata_style=3,
                ),
                wb.chart(
                    "legacy chart",
                    CORE
                    + """
Legacy | where Code == "0" | summarize ["Sign-ins"] = count() by Day = bin(TimeGenerated, 1d), Client
""",
                    "barchart",
                    title="Successful legacy sign-ins per day",
                    size=0,
                    unit=17,
                    width=35,
                    nodata="No successful legacy sign-ins.",
                    nodata_style=3,
                ),
                wb.text(
                    "legacy how",
                    "Accounts with status **In use** lose access when legacy authentication is blocked. Move them to a modern client, OAuth or a mail relay first.",
                    style="info",
                ),
            ],
            visible=wb.when("Tab", "legacy"),
        )
    )

    b.add(
        wb.group(
            "apps",
            [
                wb.table(
                    "apps table",
                    CORE
                    + WORKLOADS
                    + """
Workloads
| extend Order = case(State == "New IP address", 1, State == "Failing", 2, 3)
| order by Order asc, Signins desc
| project State, Name, Reason = case(State == "Failing", coalesce(Reason, Code), State == "New IP address", strcat_array(New, ", "), ""), Credential = case(Credentials has "clientSecret", "Client secret", Credentials has "federatedIdentityCredential", "Federated credential", Credentials has "managedIdentity", "Managed identity", Credentials has_any ("certificate", "clientAssertion"), "Certificate", "Not recorded"), Signins, Rate = round(100.0 * (Signins - Failed) / Signins, 0), Resources = strcat_array(Resources, ", "), Action = iff(State == "Failing", coalesce(Action, ""), iff(State == "New IP address", "Confirm the address, then rotate the credential if unknown", "")), LastGood
""",
                    [
                        wb.icons("State", [("Failing", "2"), ("New IP address", "4")], default="success", width="18ch"),
                        wb.fmt("Name", wb.TXT, width="30ch"),
                        wb.fmt("Reason", wb.TXT, width="28ch"),
                        wb.icons("Credential", [("Client secret", "Important")], default="Blank", width="22ch"),
                        wb.fmt("Signins", wb.BARUNDER, width="11ch", palette="blue", lo=0),
                        wb.fmt("Rate", wb.HEAT, width="14ch", palette="redGreen", lo=0, hi=100, unit=1, decimals=0),
                        wb.fmt("Resources", wb.TXT, width="40ch"),
                        wb.fmt("Action", wb.TXT, width="52ch"),
                        wb.fmt("LastGood", wb.DATE),
                    ],
                    labels={"State": "Status", "Name": "Application", "Signins": "Sign-ins", "Rate": "Success rate", "LastGood": "Last successful"},
                    title="Service principals",
                    size=0,
                    excel=True,
                    rows=1000,
                    export=[("Name", "Workload", "")],
                    nodata="No service principal sign-ins. Enable the log in the Microsoft Entra ID connector.",
                    nodata_style=4,
                ),
                wb.table(
                    "apps detail",
                    CORE
                    + """
AADServicePrincipalSignInLogs
| where TimeGenerated between (Start - 14d .. End) and ServicePrincipalName == "{Workload:escapejson}"
| summarize Success = countif(ResultType == "0"), Failed = countif(ResultType != "0"), First = min(TimeGenerated), Last = max(TimeGenerated), Resources = make_set(ResourceDisplayName, 5) by IPAddress, Country = Location, Key = ServicePrincipalCredentialKeyId
| order by First desc
| project IPAddress, Country, First, Last, Success, Failed, Resources = strcat_array(Resources, ", "), Key
""",
                    [
                        wb.fmt("IPAddress", wb.TXT, width="20ch"),
                        wb.fmt("Country", wb.TXT, width="10ch"),
                        wb.fmt("First", wb.DATE, width="20ch"),
                        wb.fmt("Last", wb.DATE, width="20ch"),
                        wb.fmt("Success", wb.TXT, width="13ch"),
                        wb.fmt("Failed", wb.TXT, width="10ch"),
                        wb.fmt("Resources", wb.TXT, width="42ch"),
                        wb.fmt("Key", wb.TXT),
                    ],
                    labels={"IPAddress": "IP address", "Success": "Successful", "Key": "Credential key ID"},
                    title="{Workload}: IP addresses and credentials",
                    size=1,
                    visible=wb.when("Workload", "", "isNotEqualTo"),
                    filter_=False,
                ),
            ],
            visible=wb.when("Tab", "apps"),
        )
    )

    b.add(
        wb.group(
            "risk",
            [
                wb.table(
                    "risk table",
                    CORE
                    + """
Signins
| where Risk in ("medium", "high") or RiskState in~ ("atRisk", "confirmedCompromised")
| extend Rank = case(Risk == "high", 3, Risk == "medium", 2, 1)
| mv-expand Detection = todynamic(iff(isempty(Detections), '[""]', Detections)) to typeof(string)
| summarize Signins = dcount(TimeGenerated), Success = dcountif(TimeGenerated, Code == "0"), Rank = max(Rank), Found = make_set_if(Detection, isnotempty(Detection), 5), Countries = make_set(Country, 5), Addresses = make_set(IPAddress, 4), First = min(TimeGenerated), (Last, RiskState) = arg_max(TimeGenerated, RiskState) by User
| extend Open = RiskState !in~ ("remediated", "dismissed", "confirmedSafe", "none")
| extend State = case(Open and Success > 0, "Open, signed in", Open, "Open, blocked", "Closed")
| order by State desc, Rank desc
| project State, User, Level = tostring(dynamic(["", "Low", "Medium", "High"])[toint(Rank)]), Found = strcat_array(Found, ", "), Signins, Success, Countries = strcat_array(Countries, ", "), Addresses = strcat_array(Addresses, ", "), RiskState, First, Last
""",
                    [
                        wb.icons("State", [("Open, signed in", "4"), ("Open, blocked", "2")], default="success", width="20ch"),
                        wb.fmt("User", wb.TXT, width="34ch"),
                        wb.severity("Level"),
                        wb.fmt("Found", wb.TXT, width="40ch"),
                        wb.fmt("Signins", wb.TXT, width="10ch"),
                        wb.fmt("Success", wb.BARUNDER, width="13ch", palette="redBright", lo=0),
                        wb.fmt("Countries", wb.TXT, width="12ch"),
                        wb.fmt("Addresses", wb.TXT, width="30ch"),
                        wb.fmt("RiskState", wb.TXT, width="16ch"),
                        wb.fmt("First", wb.DATE, width="20ch"),
                        wb.fmt("Last", wb.DATE),
                    ],
                    labels={
                        "State": "Status",
                        "User": "Account",
                        "Level": "Risk",
                        "Found": "Detections",
                        "Signins": "Sign-ins",
                        "Success": "Successful",
                        "Addresses": "IP addresses",
                        "RiskState": "Risk state",
                    },
                    title="Accounts with medium or high sign-in risk",
                    size=0,
                    excel=True,
                    rows=1000,
                    export=[("User", "Account", "")],
                    nodata="No medium or high risk sign-ins. Requires Microsoft Entra ID P2.",
                    nodata_style=3,
                ),
            ],
            visible=wb.when("Tab", "risk"),
        )
    )

    b.add(
        wb.links(
            b,
            "account link",
            [
                wb.open_book(
                    "EntityBook",
                    "Open entity investigation: {Account}",
                    [("Entity", "Account"), ("Workspace", "Workspace"), ("Data", "Data"), ("TimeRange", "TimeRange")],
                )
            ],
            visible=[wb.when("EntityBook", "", "isNotEqualTo"), wb.when("Account", "", "isNotEqualTo")],
        )
    )
    return b
