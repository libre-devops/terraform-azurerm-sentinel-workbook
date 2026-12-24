import data as w
import wb
from common import PRE, D, header, live, sample, summary

ABOUT = """
### Definitions
- **Finding**: one kind of suspicious event on a device: a command, a regular connection, malware, tampering, failed logons or an alert.
- **Priority**: Critical is three or more findings of level High. High is one or two. Medium and Low follow the highest level found.
- **Regular connections**: at least 12 connections from one process to one public destination, with intervals that vary by 40% or less, seen on three devices or fewer.
- **Interval variation**: spread between the 10th and 90th percentile of the interval, as a share of the median.
- **Devices with this command**: number of devices with the same finding in the time range. A low number means the command is rare.
- **Ready to block**: attack surface reduction rule without audited events in the time range. Block Webshell creation for Servers has no event type and is not listed.
- **Inactive**: onboarded device without data for more than 7 days.

Software inventory and vulnerabilities are not available in Microsoft Sentinel. Use Advanced hunting for the DeviceTvm tables.
"""

READS = [
    ("DeviceInfo", "Inventory, sensor health, onboarding", "Microsoft Defender XDR connector"),
    ("DeviceProcessEvents", "Commands and process tree", "Microsoft Defender XDR connector"),
    ("DeviceNetworkEvents", "Regular connections", "Microsoft Defender XDR connector"),
    ("DeviceEvents", "Antivirus, web protection, attack surface reduction", "Microsoft Defender XDR connector"),
    ("DeviceFileEvents", "Files created", "Microsoft Defender XDR connector"),
    ("DeviceLogonEvents", "Failed and administrator logons", "Microsoft Defender XDR connector"),
    ("SecurityAlert", "Alerts by device", "Microsoft Defender XDR connector"),
]

# action type, name, id for Intune
ASR = [
    ("AsrVulnerableSignedDriver", "Block abuse of exploited vulnerable signed drivers", "56a863a9-875e-4185-98a7-b882c64b5ce5"),
    ("AsrLsassCredentialTheft", "Block credential stealing from LSASS", "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2"),
    ("AsrPersistenceThroughWmi", "Block persistence through WMI event subscription", "e6db77e5-3df2-4cf1-b95a-636979351e5b"),
    ("AsrAdobeReaderChildProcess", "Block Adobe Reader from creating child processes", "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c"),
    ("AsrOfficeChildProcess", "Block Office applications from creating child processes", "d4f940ab-401b-4efc-aadc-ad5f3c50688a"),
    ("AsrExecutableEmailContent", "Block executable content from email client and webmail", "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550"),
    ("AsrUntrustedExecutable", "Block executable files unless they meet prevalence, age or trusted list criteria", "01443614-cd74-433a-b99e-2ecdc07bfc25"),
    ("AsrObfuscatedScript", "Block execution of potentially obfuscated scripts", "5beb7efe-fd9a-4556-801d-275e5ffc04cc"),
    ("AsrScriptExecutableDownload", "Block JavaScript or VBScript from launching downloaded content", "d3e037e1-3eb8-44c8-a917-57927947596d"),
    ("AsrExecutableOfficeContent", "Block Office applications from creating executable content", "3b576869-a4ec-4529-8536-b80a7769e899"),
    ("AsrOfficeProcessInjection", "Block Office applications from injecting code into other processes", "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84"),
    ("AsrOfficeCommAppChildProcess", "Block Office communication application from creating child processes", "26190899-1602-49e8-8b27-eb1d0a1ce869"),
    ("AsrPsexecWmiChildProcess", "Block process creations originating from PSExec and WMI commands", "d1e49aac-8f56-4280-b9ba-993a6d77406c"),
    ("AsrSafeModeReboot", "Block rebooting machine in Safe Mode", "33ddedf1-c6e0-47cb-833e-de6133960387"),
    ("AsrUntrustedUsbProcess", "Block untrusted and unsigned processes that run from USB", "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4"),
    ("AsrAbusedSystemTool", "Block use of copied or impersonated system tools", "c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb"),
    ("AsrOfficeMacroWin32ApiCalls", "Block Win32 API calls from Office macros", "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b"),
    ("AsrRansomware", "Use advanced protection against ransomware", "c1db55ab-c21a-4637-bb3f-a12568109d35"),
]

# file names, command pattern, level, finding, technique. First match wins.
COMMANDS = [
    ('File == "rundll32.exe" and Cmd matches regex @"(?i)comsvcs.*(minidump|#24)"', "High", "LSASS memory dump", "T1003.001"),
    ('File in ("procdump.exe", "procdump64.exe") and Cmd has "lsass"', "High", "LSASS memory dump", "T1003.001"),
    ('File == "reg.exe" and Cmd matches regex @"(?i)\\bsave\\b.*hklm\\\\(sam|security|system)\\b"', "High", "Registry hive export", "T1003.002"),
    ('File == "ntdsutil.exe" and Cmd matches regex @"(?i)\\bifm\\b|ac\\w*\\s+i\\w*\\s+ntds"', "High", "NTDS database export", "T1003.003"),
    (
        'Cmd matches regex @"(?i)delete\\s+shadows|shadowcopy\\s+delete|delete\\s+catalog|recoveryenabled\\s+no"',
        "High",
        "Backup or shadow copy deletion",
        "T1490",
    ),
    ('File == "wevtutil.exe" and Cmd matches regex @"(?i)\\s(cl|clear-log)\\s"', "High", "Event log cleared", "T1070.001"),
    ('File == "mshta.exe" and Cmd matches regex @"(?i)https?:|javascript:|vbscript:"', "High", "Remote script with mshta", "T1218.005"),
    ('File == "regsvr32.exe" and Cmd matches regex @"(?i)/i:http|scrobj"', "High", "Remote script with regsvr32", "T1218.010"),
    ('File == "certutil.exe" and Cmd matches regex @"(?i)[-/](urlcache|verifyctl|decode)"', "High", "Download or decode with certutil", "T1140"),
    (
        'File in ("powershell.exe", "pwsh.exe") and Cmd matches regex @"(?i)\\s-e(nc|c|ncodedcommand)?\\s+[A-Za-z0-9+/=][A-Za-z0-9+/=][A-Za-z0-9+/=][A-Za-z0-9+/=][A-Za-z0-9+/=][A-Za-z0-9+/=][A-Za-z0-9+/=][A-Za-z0-9+/=]+"',
        "High",
        "Encoded PowerShell",
        "T1059.001",
    ),
    (
        'File in ("powershell.exe", "pwsh.exe") and Cmd matches regex @"(?i)downloadstring|downloadfile|invoke-webrequest|\\biwr\\b|net\\.webclient|start-bitstransfer"',
        "Medium",
        "PowerShell download",
        "T1105",
    ),
    (
        'File in ("wscript.exe", "cscript.exe") and Cmd matches regex @"(?i)\\\\(downloads|temp|appdata)\\\\"',
        "High",
        "Script from a download folder",
        "T1059.007",
    ),
    ('File == "schtasks.exe" and Cmd has "/create"', "Medium", "Scheduled task created", "T1053.005"),
    ('File == "sc.exe" and Cmd matches regex @"(?i)\\screate\\s|binpath"', "Medium", "Service created or changed", "T1543.003"),
    ('File == "netsh.exe" and Cmd matches regex @"(?i)portproxy|advfirewall.*off"', "Medium", "Firewall or port proxy change", "T1562.004"),
    ('File in ("net.exe", "net1.exe") and Cmd matches regex @"(?i)localgroup\\s+administrators.*/add"', "High", "Local administrator added", "T1098"),
    ('File in ("net.exe", "net1.exe") and Cmd matches regex @"(?i)(domain|enterprise) admins"', "Medium", "Administrator group query", "T1069.002"),
    ('File == "nltest.exe"', "Medium", "Domain trust query", "T1482"),
    ('File in ("psexec.exe", "psexec64.exe", "psexesvc.exe")', "Medium", "PsExec", "T1569.002"),
    ('File == "wmic.exe" and Cmd matches regex @"(?i)process\\s+call\\s+create"', "Medium", "Process creation with WMI", "T1047"),
    ('File in ("cmd.exe", "powershell.exe") and InitiatingProcessFileName =~ "wmiprvse.exe"', "Medium", "Remote command through WMI", "T1047"),
    ('File == "bitsadmin.exe" and Cmd has "/transfer"', "Low", "BITS transfer", "T1197"),
    ('File == "whoami.exe" and Cmd matches regex @"(?i)/(groups|priv|all)"', "Low", "Privilege query", "T1033"),
    ("Dropped", "Medium", "Program without publisher in a user-writable folder", "T1036.005"),
]
FILES = [
    "rundll32.exe",
    "procdump.exe",
    "procdump64.exe",
    "reg.exe",
    "ntdsutil.exe",
    "vssadmin.exe",
    "wmic.exe",
    "wbadmin.exe",
    "bcdedit.exe",
    "wevtutil.exe",
    "mshta.exe",
    "regsvr32.exe",
    "certutil.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "schtasks.exe",
    "sc.exe",
    "netsh.exe",
    "net.exe",
    "net1.exe",
    "nltest.exe",
    "psexec.exe",
    "psexec64.exe",
    "psexesvc.exe",
    "cmd.exe",
    "bitsadmin.exe",
    "whoami.exe",
]


def quoted(xs):
    return ", ".join(f'"{x}"' for x in xs)


FLEET = (
    PRE
    + r"""
let Since = datetime({TimeRange:startISO});
let Until = datetime({TimeRange:endISO});
let Fleet = materialize(DeviceInfo
    | where TimeGenerated > T0 - 14d
    | summarize arg_max(TimeGenerated, DeviceName, OSPlatform, MachineGroup, OnboardingStatus, SensorHealthState, ClientVersion, IsInternetFacing, LoggedOnUsers, DeviceType, DeviceCategory) by DeviceId
    | extend Short = tolower(tostring(split(DeviceName, ".")[0])), Person = tostring(LoggedOnUsers[0].UserName)
    | where "{Group:escapejson}" == "all" or MachineGroup == "{Group:escapejson}");
let Onboarded = Fleet | where OnboardingStatus =~ "Onboarded";
"""
)

FOUND = (
    r"""
let Runs = materialize(DeviceProcessEvents
    | where TimeGenerated between (Since .. Until)
    | extend Dropped = isempty(ProcessVersionInfoCompanyName) and FolderPath has_any ("ProgramData", "Temp", @"Users\Public")
    | where FileName in~ ("""
    + quoted(FILES)
    + r""") or Dropped
    | extend File = tolower(FileName), Cmd = ProcessCommandLine
    | extend Hit = case(
        """
    + ",\n        ".join(f'{cond}, "{level}|{name}|{tech}"' for cond, level, name, tech in COMMANDS)
    + r""",
        "")
    | where isnotempty(Hit) and DeviceId in (Fleet)
    | extend Level = tostring(split(Hit, "|")[0]), What = tostring(split(Hit, "|")[1]), Technique = tostring(split(Hit, "|")[2])
    | project Time = TimeGenerated, DeviceId, DeviceName, Level, What, Technique, FileName, Cmd, Who = coalesce(AccountUpn, AccountName), Parent = InitiatingProcessFileName, ProcessId, InitiatingProcessId);
let Public = DeviceNetworkEvents
    | where TimeGenerated between (Since .. Until) and RemoteIPType =~ "Public" and ActionType in ("ConnectionSuccess", "ConnectionFound", "HttpConnectionInspected")
    | extend Site = coalesce(RemoteUrl, RemoteIP), Process = InitiatingProcessFileName, Company = InitiatingProcessVersionInfoCompanyName;
let Rare = Public | summarize N = count(), Devices = dcount(DeviceId) by Site, Process | where N >= 12 and Devices <= 3;
let Beacons = materialize(Public
    | join kind=inner Rare on Site, Process
    | sort by DeviceId asc, Site asc, Process asc, TimeGenerated asc
    | extend Gap = iff(prev(DeviceId) == DeviceId and prev(Site) == Site and prev(Process) == Process, (TimeGenerated - prev(TimeGenerated)) / 1s, real(null))
    | where isnull(Gap) or Gap > 1
    | summarize N = count(), First = min(TimeGenerated), Last = max(TimeGenerated), (P10, Every, P90) = percentiles(Gap, 10, 50, 90), Ips = make_set(RemoteIP, 3), Company = take_any(Company), Who = take_any(InitiatingProcessAccountName), Devices = take_any(Devices) by DeviceId, DeviceName, Site, Process
    | extend Jitter = round(100.0 * (P90 - P10) / Every, 0)
    | where N >= 12 and Every >= 20 and Jitter <= 40 and DeviceId in (Fleet)
    | extend Level = case(isempty(Company), "High", Devices == 1, "Medium", "Low"));
let Guard = materialize(DeviceEvents
    | where TimeGenerated between (Since .. Until) and ActionType in ("AntivirusDetection", "TamperingAttempt", "SmartScreenUrlWarning", "SmartScreenAppWarning", "ExploitGuardNetworkProtectionBlocked", "ExploitGuardNetworkProtectionAudited")
    | where DeviceId in (Fleet)
    | extend X = todynamic(AdditionalFields)
    | extend Threat = tostring(X.ThreatName), Fixed = tobool(X.WasRemediated), Category = coalesce(tostring(X.ResponseCategory), tostring(X.Experience)));
let Alerts = materialize(SecurityAlert
    | where TimeGenerated between (Since .. Until)
    | summarize arg_max(TimeGenerated, AlertName, AlertSeverity, Entities, Tactics, ProviderName) by SystemAlertId
    | mv-expand Entity = todynamic(Entities)
    | where Entity.Type =~ "host"
    | extend Short = tolower(tostring(split(tostring(Entity.HostName), ".")[0]))
    | join kind=inner (Fleet | project Short, DeviceId, DeviceName) on Short
    | summarize Time = min(TimeGenerated) by SystemAlertId, AlertName, AlertSeverity, Tactics, DeviceId, DeviceName);
let Findings = materialize(union
    (Runs | project Time, DeviceId, DeviceName, Level, What, Detail = Cmd, Who),
    (Beacons | project Time = Last, DeviceId, DeviceName, Level, What = "Regular connections", Detail = strcat(Process, " to ", Site), Who),
    (Guard | where ActionType == "AntivirusDetection" | project Time = TimeGenerated, DeviceId, DeviceName, Level = iff(Fixed == true, "Low", "High"), What = iff(Fixed == true, "Malware remediated", "Malware not remediated"), Detail = strcat(Threat, " in ", FileName), Who = ""),
    (Guard | where ActionType == "TamperingAttempt" | project Time = TimeGenerated, DeviceId, DeviceName, Level = "High", What = "Tampering with antivirus", Detail = strcat(InitiatingProcessFileName, " ", X.TamperingAction), Who = ""),
    (Guard | where ActionType startswith "ExploitGuard" or ActionType startswith "SmartScreen" | project Time = TimeGenerated, DeviceId, DeviceName, Level = iff(Category =~ "CommandAndControl", "High", "Low"), What = iff(Category =~ "CommandAndControl", "Command-and-control destination", "Web protection warning"), Detail = RemoteUrl, Who = ""),
    (DeviceLogonEvents | where TimeGenerated between (Since .. Until) and ActionType == "LogonFailed" and RemoteIPType =~ "Public" | summarize Time = max(TimeGenerated), N = count(), Ips = dcount(RemoteIP) by DeviceId, DeviceName | where N >= 50 and DeviceId in (Fleet)
        | project Time, DeviceId, DeviceName, Level = "Medium", What = "Failed logons from the internet", Detail = strcat(Thousands(N), " from ", Ips, " IP addresses"), Who = ""),
    (Alerts | project Time, DeviceId, DeviceName, Level = iff(AlertSeverity == "Informational", "Low", AlertSeverity), What = strcat("Alert: ", AlertName), Detail = Tactics, Who = ""));
let Ranked = materialize(Findings
    | summarize N = count(), First = min(Time), Last = max(Time), Step = min(case(Level == "High", 0, Level == "Medium", 1, 2)) by DeviceId, What
    | sort by DeviceId asc, Step asc, N desc
    | summarize High = countif(Step == 0), Medium = countif(Step == 1), Events = sum(N), First = min(First), Last = max(Last), Names = make_list(What, 12) by DeviceId
    | extend Priority = case(High >= 3, "Critical", High >= 1, "High", Medium >= 1, "Medium", "Low"), Rank = case(High >= 3, 0, High >= 1, 1, Medium >= 1, 2, 3)
    | join kind=inner Fleet on DeviceId);
"""
)

COVER = """
let Versions = Onboarded | where OSPlatform startswith "Windows" and isnotempty(ClientVersion) | summarize N = count() by ClientVersion;
let Latest = toscalar(Versions | where N >= 3 | extend V = parse_version(ClientVersion) | top 1 by V desc | project ClientVersion);
let Cover = materialize(Fleet
    | extend Reason = case(
        OnboardingStatus =~ "Can be onboarded", "Not onboarded",
        OnboardingStatus !~ "Onboarded", "",
        SensorHealthState =~ "Inactive" or TimeGenerated < T0 - 7d, "Inactive",
        SensorHealthState =~ "ImpairedCommunication", "Impaired communication",
        SensorHealthState =~ "NoSensorData", "No sensor data",
        OSPlatform startswith "Windows" and parse_version(ClientVersion) < parse_version(Latest), "Older sensor version",
        "Healthy"));
"""

AUDIT = (
    """
let Rules = datatable(Rule:string, Name:string, Guid:string)[
    """
    + ",\n    ".join(f'"{a}", "{n}", "{g}"' for a, n, g in ASR)
    + """];
let Asr = materialize(DeviceEvents
    | where TimeGenerated between (Since .. Until) and ActionType startswith "Asr" and DeviceId in (Fleet)
    | extend Rule = replace_regex(ActionType, "(ed)?(Audited|Blocked|WarnBypassed)$", ""), Mode = case(ActionType endswith "Audited", "Audited", ActionType endswith "Blocked", "Blocked", "Bypassed"), Program = coalesce(InitiatingProcessFolderPath, InitiatingProcessFileName));
"""
)


def level_icons(col="Level", width="12ch"):
    return wb.icons(col, [("Critical", "4"), ("High", "Sev0"), ("Medium", "Sev1"), ("Low", "Sev2")], width=width)


def build():
    b = wb.Book("Microsoft Defender for Endpoint")
    header(
        b,
        "Microsoft Defender for Endpoint",
        "Devices by priority, suspicious commands, regular connections, attack surface reduction, antivirus and sensor health.",
        (3 * D, [D, 3 * D, 7 * D, 14 * D]),
        ABOUT,
        READS,
        live(["DeviceInfo", "DeviceProcessEvents", "DeviceNetworkEvents", "DeviceEvents", "DeviceFileEvents", "DeviceLogonEvents", "SecurityAlert"]),
        sample(
            w.INCIDENTS,
            w.PEOPLE,
            w.DEVICES.replace("let DeviceInfo =", "let AllDeviceInfo ="),
            "let DeviceInfo = materialize(AllDeviceInfo | where SensorHealthState != 'Inactive');",
            w.ENDPOINT,
            w.LOGONS,
            w.PROTECTION,
        ),
        multi=False,
        after=[wb.p_book(b, "EntityBook", "Entity investigation")],
    )
    b.add(
        wb.params(
            "group settings",
            [
                wb.p_query(
                    b,
                    "Group",
                    "Device group",
                    PRE
                    + """
union (print value = "all", label = "All device groups", selected = true),
    (DeviceInfo | where TimeGenerated > T0 - 7d and isnotempty(MachineGroup) | distinct MachineGroup | project value = MachineGroup, label = MachineGroup, selected = false | order by label asc)
""",
                    desc="Device groups of Defender for Endpoint.",
                )
            ],
        )
    )
    b.add(
        summary(
            "summary",
            FLEET
            + FOUND
            + COVER
            + AUDIT
            + """
let Checks = union
    (Cover | summarize N = countif(OnboardingStatus =~ "Onboarded"), Not = countif(Reason == "Not onboarded")
        | project O = 1, State = iff(Not > 0, "Warning", "Healthy"), Check = "Onboarding", Result = strcat(Thousands(N), " devices onboarded"), Details = iff(Not > 0, strcat(Not, " discovered devices can be onboarded"), "")),
    (Cover | where Reason in ("Inactive", "Impaired communication", "No sensor data") | summarize N = count() by Reason | order by N desc | summarize Sum = sum(N), L = make_list(strcat(Reason, " ", N))
        | project O = 2, State = iff(Sum > 0, "Warning", "Healthy"), Check = "Sensor health", Result = iff(Sum > 0, strcat(Some(Sum, "device", "devices"), " with a sensor problem"), "All onboarded devices report"), Details = strcat_array(L, ", ")),
    (Ranked | where Rank <= 1 | order by Rank asc, High desc | summarize N = count(), Top = min(Rank), L = make_list(strcat(DeviceName, " (", High, ")"), 5)
        | project O = 3, State = case(N == 0, "Healthy", Top == 0, "Critical", "Warning"), Check = "Devices with priority Critical or High", Result = iff(N == 0, "None", tostring(N)), Details = iff(N == 0, "", strcat("High findings: ", strcat_array(L, ", ")))),
    (Findings | where What in ("Malware not remediated", "Tampering with antivirus", "Command-and-control destination") | summarize N = count(), L = make_set(strcat(DeviceName, ": ", tolower(What)), 3)
        | project O = 4, State = iff(N > 0, "Critical", "Healthy"), Check = "Active threats", Result = iff(N == 0, "None", Some(N, "event", "events")), Details = strcat_array(L, ". ")),
    (Beacons | where Level != "Low" | order by Level asc | summarize N = count(), Bad = countif(Level == "High"), L = make_list(strcat(DeviceName, ": ", Process, " to ", Site, " every ", Took(Every * 1s)), 2)
        | project O = 5, State = case(Bad > 0, "Critical", N > 0, "Warning", "Healthy"), Check = "Regular connections", Result = iff(N == 0, "None", Some(N, "rare destination", "rare destinations")), Details = strcat_array(L, ". ")),
    (Rules | join kind=leftouter (Asr | where Mode == "Audited" | summarize N = count() by Rule) on Rule | summarize Quiet = countif(isnull(N)), Busy = countif(N > 0)
        | project O = 6, State = "Info", Check = "Attack surface reduction", Result = strcat(Quiet, " of ", Quiet + Busy, " rules without audited events"), Details = iff(Busy > 0, strcat(Some(Busy, "rule", "rules"), " with audited events to review"), ""));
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
                ("devices", "Devices"),
                ("commands", "Commands"),
                ("connections", "Regular connections"),
                ("asr", "Attack surface reduction"),
                ("protection", "Antivirus and web protection"),
                ("sensors", "Sensor health"),
            ],
        )
    )

    # ---- devices, and one device in depth
    mine = wb.when("Device", "", "isNotEqualTo")
    b.add(
        wb.group(
            "devices",
            [
                wb.table(
                    "devices table",
                    FLEET
                    + FOUND
                    + """
Ranked
| order by Rank asc, High desc, Events desc
| project Priority, DeviceName, Names = strcat_array(Names, ", "), High, Medium, Events, Last, Person, MachineGroup, OSPlatform, Exposed = iff(IsInternetFacing == true, "Yes", ""), Url = strcat("https://security.microsoft.com/machines/", DeviceId), DeviceId
""",
                    [
                        level_icons("Priority", "13ch"),
                        wb.fmt("DeviceName", wb.TXT, width="22ch"),
                        wb.fmt("Names", wb.TXT, width="70ch"),
                        wb.fmt("High", wb.HEAT, width="9ch", palette="orange", lo=0),
                        wb.fmt("Medium", wb.HEAT, width="10ch", palette="yellow", lo=0),
                        wb.fmt("Events", wb.TXT, width="9ch"),
                        wb.fmt("Last", wb.DATE, width="20ch"),
                        wb.fmt("Person", wb.TXT, width="16ch"),
                        wb.fmt("MachineGroup", wb.TXT, width="20ch"),
                        wb.fmt("OSPlatform", wb.TXT, width="19ch"),
                        wb.icons("Exposed", [("Yes", "2")], width="16ch"),
                        wb.fmt("Url", wb.LINK, link="Url", label="Open", width="10ch"),
                        wb.fmt("DeviceId", wb.HIDDEN),
                    ],
                    labels={
                        "DeviceName": "Device",
                        "Names": "Findings",
                        "Last": "Last finding",
                        "Person": "User",
                        "MachineGroup": "Device group",
                        "OSPlatform": "Operating system",
                        "Exposed": "Internet facing",
                        "Url": "Device page",
                    },
                    title="Devices by priority. Select a device for its process tree and timeline.",
                    size=0,
                    excel=True,
                    rows=1000,
                    nodata="No findings in the selected period.",
                    nodata_style=3,
                    export=[("DeviceId", "Device", ""), ("DeviceName", "DeviceName", "")],
                ),
                wb.group(
                    "device detail",
                    [
                        wb.links(
                            b,
                            "device link",
                            [
                                wb.open_book(
                                    "EntityBook",
                                    "Open entity investigation: {DeviceName}",
                                    [("Entity", "DeviceName"), ("Workspace", "Workspace"), ("Data", "Data"), ("TimeRange", "TimeRange")],
                                )
                            ],
                            visible=wb.when("EntityBook", "", "isNotEqualTo"),
                        ),
                        wb.graph(
                            "device graph",
                            FLEET
                            + FOUND
                            + r"""
let Marked = Runs | where DeviceId == "{Device}" | summarize Level = min(Level), What = take_any(What) by ProcessId, FileName;
let Seeds = Runs | where DeviceId == "{Device}" | mv-expand P = pack_array(ProcessId, InitiatingProcessId) to typeof(long) | distinct P;
let Rows = materialize(DeviceProcessEvents
    | where TimeGenerated between (Since .. Until) and DeviceId == "{Device}" and (ProcessId in (Seeds) or InitiatingProcessId in (Seeds))
    | top 40 by TimeGenerated asc);
let Links = union
    (Rows | project Source = strcat(InitiatingProcessId, ":", InitiatingProcessFileName), Target = strcat(ProcessId, ":", FileName), Time = TimeGenerated),
    (Rows | where InitiatingProcessParentId > 0 | project Source = strcat(InitiatingProcessParentId, ":", InitiatingProcessParentFileName), Target = strcat(InitiatingProcessId, ":", InitiatingProcessFileName), Time = TimeGenerated)
    | where Source != Target
    | summarize Time = min(Time) by Source, Target;
let Nodes = Links | mv-expand Id = pack_array(Source, Target) to typeof(string) | summarize Time = min(Time) by Id
    | extend ProcessId = tolong(split(Id, ":")[0]), FileName = tostring(split(Id, ":")[1])
    | join kind=leftouter Marked on ProcessId, FileName
    | project Id, Name = FileName, Kind = coalesce(What, ""), Detail = Clock(Time), State = coalesce(Level, "None");
union Nodes, (Links | project Source, Target)
""",
                            colour="State",
                            colour_kind="thresholds",
                            cases=[("High", "redBright"), ("Medium", "orange"), ("Low", "yellow")],
                            bottom="Detail",
                            static=90,
                            orientation=1,
                            title="{DeviceName}: process tree",
                            size=0,
                            width=50,
                            nodata="No suspicious processes on this device.",
                        ),
                        wb.table(
                            "device timeline",
                            FLEET
                            + FOUND
                            + r"""
union
    (Findings | where DeviceId == "{Device}" and What !in ("Regular connections") | project Time, Level, What, Detail, Who),
    (DeviceFileEvents | where TimeGenerated between (Since .. Until) and DeviceId == "{Device}" and FolderPath has_any ("ProgramData", "Temp", "Downloads", @"Users\Public") | project Time = TimeGenerated, Level = "", What = strcat("File created by ", InitiatingProcessFileName), Detail = strcat(FolderPath, iff(isempty(FileOriginUrl), "", strcat(" from ", FileOriginUrl))), Who = InitiatingProcessAccountName),
    (Beacons | where DeviceId == "{Device}" | project Time = First, Level, What = strcat("First connection to ", Site), Detail = strcat(Process, ", then every ", Took(Every * 1s)), Who),
    (DeviceLogonEvents | where TimeGenerated between (Since .. Until) and DeviceId == "{Device}" and ActionType == "LogonSuccess" and IsLocalAdmin == true and LogonType in ("Network", "RemoteInteractive") | summarize Time = min(TimeGenerated) by AccountName, LogonType, RemoteIP | project Time, Level = "", What = strcat("Administrator logon, ", iff(LogonType == "RemoteInteractive", "remote desktop", "network")), Detail = RemoteIP, Who = AccountName)
| order by Time asc
| project Time, Level, What, Detail, Who
""",
                            [
                                wb.fmt("Time", wb.DATE, width="20ch"),
                                level_icons(),
                                wb.fmt("What", wb.TXT, width="34ch"),
                                wb.fmt("Detail", wb.TXT, width="60ch"),
                                wb.fmt("Who", wb.TXT),
                            ],
                            labels={"What": "Event", "Detail": "Details", "Who": "Account"},
                            title="{DeviceName}: timeline",
                            size=0,
                            width=50,
                            excel=True,
                            nodata="No events.",
                        ),
                    ],
                    visible=mine,
                    border=True,
                    margin="8px 0",
                ),
            ],
            visible=wb.when("Tab", "devices"),
        )
    )

    # ---- commands
    b.add(
        wb.group(
            "commands",
            [
                wb.table(
                    "commands table",
                    FLEET
                    + FOUND
                    + """
Runs
| summarize N = count(), Devices = dcount(DeviceId), Names = make_set(DeviceName, 4), Who = make_set(Who, 4), Last = max(Time), Trend = make_list(Time, 200) by Level, What, Technique
| order by case(Level == "High", 0, Level == "Medium", 1, 2) asc, Devices asc
| project Level, What, Technique, Devices, N, Names = strcat_array(Names, ", "), Who = strcat_array(Who, ", "), Last, Url = strcat("https://attack.mitre.org/techniques/", replace_string(Technique, ".", "/"))
""",
                    [
                        level_icons(),
                        wb.fmt("What", wb.TXT, width="42ch"),
                        wb.fmt("Technique", wb.LINK, link="Url", width="13ch"),
                        wb.fmt("Devices", wb.BARUNDER, width="21ch", palette="blue", lo=0),
                        wb.fmt("N", wb.TXT, width="9ch"),
                        wb.fmt("Names", wb.TXT, width="38ch"),
                        wb.fmt("Who", wb.TXT, width="38ch"),
                        wb.fmt("Last", wb.DATE, width="20ch"),
                        wb.fmt("Url", wb.HIDDEN),
                    ],
                    labels={"What": "Command", "Devices": "Devices with this command", "N": "Runs", "Names": "Devices", "Who": "Accounts", "Last": "Last run"},
                    title="Suspicious commands. Select one to list its runs.",
                    size=0,
                    excel=True,
                    nodata="No suspicious commands in the selected period.",
                    nodata_style=3,
                    export=[("What", "Command", "")],
                ),
                wb.table(
                    "commands runs",
                    FLEET
                    + FOUND
                    + r"""
Runs
| where What == "{Command}"
| extend Encoded = extract(@"(?i)\s-e(nc|c|ncodedcommand)?\s+([A-Za-z0-9+/=]+)", 2, Cmd)
| extend Decoded = iff(What == "Encoded PowerShell", replace_string(base64_decode_tostring(Encoded), "\0", ""), "")
| order by Time desc
| project Time, DeviceName, Who, Parent, Cmd, Decoded, DeviceId
""",
                    [
                        wb.fmt("Time", wb.DATE, width="20ch"),
                        wb.fmt("DeviceName", wb.TXT, width="20ch"),
                        wb.fmt("Who", wb.TXT, width="26ch"),
                        wb.fmt("Parent", wb.TXT, width="18ch"),
                        wb.fmt("Cmd", wb.TXT, width="80ch"),
                        wb.fmt("Decoded", wb.TXT),
                        wb.fmt("DeviceId", wb.HIDDEN),
                    ],
                    labels={"DeviceName": "Device", "Who": "Account", "Parent": "Parent process", "Cmd": "Command line", "Decoded": "Decoded command"},
                    title="{Command}: runs",
                    size=0,
                    excel=True,
                    visible=wb.when("Command", "", "isNotEqualTo"),
                    export=[("DeviceName", "PickedDevice", "")],
                ),
                wb.links(
                    b,
                    "command link",
                    [
                        wb.open_book(
                            "EntityBook",
                            "Open entity investigation: {PickedDevice}",
                            [("Entity", "PickedDevice"), ("Workspace", "Workspace"), ("Data", "Data"), ("TimeRange", "TimeRange")],
                        )
                    ],
                    visible=[wb.when("EntityBook", "", "isNotEqualTo"), wb.when("PickedDevice", "", "isNotEqualTo")],
                ),
            ],
            visible=wb.when("Tab", "commands"),
        )
    )

    # ---- connections at a fixed interval
    b.add(
        wb.group(
            "connections",
            [
                wb.table(
                    "connections table",
                    FLEET
                    + FOUND
                    + """
Beacons
| order by case(Level == "High", 0, Level == "Medium", 1, 2) asc, N desc
| project Level, DeviceName, Process, Company = iff(isempty(Company), "None", Company), Site, Ips = strcat_array(Ips, ", "), Every = Took(Every * 1s), Jitter, N, Length = Took(Last - First), Last, Devices, DeviceId
""",
                    [
                        level_icons(),
                        wb.fmt("DeviceName", wb.TXT, width="20ch"),
                        wb.fmt("Process", wb.TXT, width="20ch"),
                        wb.fmt("Company", wb.TXT, width="18ch"),
                        wb.fmt("Site", wb.TXT, width="30ch"),
                        wb.fmt("Ips", wb.TXT, width="20ch"),
                        wb.fmt("Every", wb.TXT, width="13ch"),
                        wb.fmt("Jitter", wb.TXT, width="17ch", unit=1),
                        wb.fmt("N", wb.BARUNDER, width="13ch", palette="orange", lo=0),
                        wb.fmt("Length", wb.TXT, width="13ch"),
                        wb.fmt("Last", wb.DATE, width="20ch"),
                        wb.fmt("Devices", wb.TXT, width="10ch"),
                        wb.fmt("DeviceId", wb.HIDDEN),
                    ],
                    labels={
                        "DeviceName": "Device",
                        "Company": "Publisher",
                        "Site": "Destination",
                        "Ips": "IP addresses",
                        "Every": "Interval",
                        "Jitter": "Interval variation",
                        "N": "Connections",
                        "Length": "Duration",
                        "Last": "Last connection",
                    },
                    title="Regular connections to rare public destinations",
                    size=0,
                    excel=True,
                    nodata="No regular connections to rare destinations.",
                    nodata_style=3,
                    export=[("Site", "Site", ""), ("DeviceId", "SiteDevice", ""), ("DeviceName", "SiteDeviceName", "")],
                ),
                wb.chart(
                    "connections chart",
                    FLEET
                    + """
DeviceNetworkEvents
| where TimeGenerated between (Since .. Until) and DeviceId == "{SiteDevice}" and coalesce(RemoteUrl, RemoteIP) == "{Site:escapejson}"
| summarize Connections = count() by bin(TimeGenerated, {TimeRange:grain}), InitiatingProcessFileName
""",
                    "barchart",
                    title="{SiteDeviceName} to {Site}: connections over time",
                    size=1,
                    unit=17,
                    width=50,
                    visible=wb.when("Site", "", "isNotEqualTo"),
                ),
                wb.table(
                    "connections origin",
                    FLEET
                    + r"""
let Programs = DeviceNetworkEvents | where TimeGenerated between (Since .. Until) and DeviceId == "{SiteDevice}" and coalesce(RemoteUrl, RemoteIP) == "{Site:escapejson}" | distinct FileName = tolower(InitiatingProcessFileName);
union
    (DeviceFileEvents | where TimeGenerated > Since - 7d and DeviceId == "{SiteDevice}" and tolower(FileName) in (Programs) | project Time = TimeGenerated, What = "File created", Detail = strcat(FolderPath, " by ", InitiatingProcessFileName)),
    (DeviceProcessEvents | where TimeGenerated > Since - 7d and DeviceId == "{SiteDevice}" and tolower(FileName) in (Programs) | top 5 by TimeGenerated asc | project Time = TimeGenerated, What = "Process started", Detail = strcat(ProcessCommandLine, ", parent ", InitiatingProcessFileName)),
    (DeviceNetworkEvents | where TimeGenerated > Since - 7d and coalesce(RemoteUrl, RemoteIP) == "{Site:escapejson}" | summarize Time = min(TimeGenerated) by DeviceName | project Time, What = "First connection", Detail = DeviceName)
| order by Time asc
""",
                    [wb.fmt("Time", wb.DATE, width="20ch"), wb.fmt("What", wb.TXT, width="18ch"), wb.fmt("Detail", wb.TXT)],
                    labels={"What": "Event", "Detail": "Details"},
                    title="Origin of the process",
                    size=1,
                    width=50,
                    filter_=False,
                    visible=wb.when("Site", "", "isNotEqualTo"),
                    nodata="No file or process events for this program.",
                ),
            ],
            visible=wb.when("Tab", "connections"),
        )
    )

    # ---- attack surface reduction
    b.add(
        wb.group(
            "asr",
            [
                wb.table(
                    "asr table",
                    FLEET
                    + AUDIT
                    + """
let Top = Asr | where Mode == "Audited" | summarize N = count() by Rule, Program | partition hint.strategy=native by Rule (top 3 by N desc) | summarize Three = sum(N) by Rule;
Rules
| join kind=leftouter (Asr | summarize Audited = countif(Mode == "Audited"), Blocked = countif(Mode == "Blocked"), Bypassed = countif(Mode == "Bypassed"), Devices = dcount(DeviceId), Programs = dcountif(Program, Mode == "Audited"), Last = max(TimeGenerated) by Rule) on Rule
| join kind=leftouter Top on Rule
| extend Audited = coalesce(Audited, 0), Blocked = coalesce(Blocked, 0), Share = iff(Audited > 0, 100.0 * Three / Audited, real(null))
| project State = case(Audited == 0 and Blocked == 0, "Ready to block", Audited == 0, "Blocking", Programs <= 3, "Review exclusions", "Keep in audit mode"), Name, Audited, Blocked, Devices = coalesce(Devices, 0), Programs = coalesce(Programs, 0), Next = case(Audited == 0 and Blocked == 0, "Set to block. No audited events in the period", Audited == 0, "", Programs <= 3, strcat("Check ", Some(Programs, "program", "programs"), ", exclude the legitimate ones, then set to block"), strcat("Top 3 programs cause ", toint(Share), "% of the events")), Guid, Rule
| order by Audited desc, Blocked desc, Name asc
""",
                    [
                        wb.icons("State", [("Ready to block", "success"), ("Blocking", "success"), ("Review exclusions", "2")], default="info", width="20ch"),
                        wb.fmt("Name", wb.TXT, width="64ch"),
                        wb.fmt("Audited", wb.BARUNDER, width="12ch", palette="orange", lo=0),
                        wb.fmt("Blocked", wb.BARUNDER, width="12ch", palette="green", lo=0),
                        wb.fmt("Devices", wb.TXT, width="10ch"),
                        wb.fmt("Programs", wb.TXT, width="11ch"),
                        wb.fmt("Next", wb.TXT, width="60ch"),
                        wb.fmt("Guid", wb.TXT, width="36ch"),
                        wb.fmt("Rule", wb.HIDDEN),
                    ],
                    labels={"State": "Status", "Name": "Rule", "Next": "Next step", "Guid": "Rule ID"},
                    title="Attack surface reduction rules. Select a rule for its programs.",
                    size=0,
                    excel=True,
                    filter_=False,
                    export=[("Rule", "AsrRule", ""), ("Name", "AsrName", "")],
                ),
                wb.table(
                    "asr programs",
                    FLEET
                    + AUDIT
                    + """
let All = toscalar(Asr | where Rule == "{AsrRule}" | count);
Asr
| where Rule == "{AsrRule}"
| summarize N = count(), Devices = dcount(DeviceId), Names = make_set(DeviceName, 3), Modes = make_set(Mode), Last = max(TimeGenerated) by Program, Target = FolderPath
| order by N desc
| project Program, Target, N, Share = round(100.0 * N / All, 0), Devices, Names = strcat_array(Names, ", "), Modes = strcat_array(Modes, ", "), Last
""",
                    [
                        wb.fmt("Program", wb.TXT, width="58ch"),
                        wb.fmt("Target", wb.TXT, width="46ch"),
                        wb.fmt("N", wb.BARUNDER, width="10ch", palette="orange", lo=0),
                        wb.fmt("Share", wb.TXT, width="9ch", unit=1),
                        wb.fmt("Devices", wb.BARUNDER, width="10ch", palette="blue", lo=0),
                        wb.fmt("Names", wb.TXT, width="30ch"),
                        wb.fmt("Modes", wb.TXT, width="12ch"),
                        wb.fmt("Last", wb.DATE),
                    ],
                    labels={
                        "Program": "Program, path for an exclusion",
                        "Target": "File or process affected",
                        "N": "Events",
                        "Names": "Device names",
                        "Modes": "Result",
                        "Last": "Last event",
                    },
                    title="{AsrName}: programs",
                    size=0,
                    excel=True,
                    visible=wb.when("AsrRule", "", "isNotEqualTo"),
                    nodata="No events for this rule.",
                    nodata_style=3,
                ),
                wb.chart(
                    "asr chart",
                    FLEET
                    + AUDIT
                    + """
Asr | lookup Rules on Rule | summarize Events = count() by bin(TimeGenerated, {TimeRange:grain}), Name = coalesce(Name, Rule)
""",
                    "barchart",
                    title="Events over time by rule",
                    size=1,
                    unit=17,
                ),
            ],
            visible=wb.when("Tab", "asr"),
        )
    )

    # ---- antivirus and web protection
    b.add(
        wb.group(
            "protection",
            [
                wb.table(
                    "protection malware",
                    FLEET
                    + FOUND
                    + """
Guard
| where ActionType in ("AntivirusDetection", "TamperingAttempt")
| lookup kind=leftouter (Fleet | project DeviceId, Person, MachineGroup) on DeviceId
| project State = case(ActionType == "TamperingAttempt", strcat("Tampering ", tolower(tostring(X.Status))), Fixed == true, "Remediated", "Not remediated"), Threat = iff(ActionType == "TamperingAttempt", tostring(X.TamperingAction), Threat), DeviceName, Person, FolderPath, By = InitiatingProcessFileName, Time = TimeGenerated
| order by State asc, Time desc
""",
                    [
                        wb.icons("State", [("Not remediated", "4"), ("Remediated", "success")], default="2", width="21ch"),
                        wb.fmt("Threat", wb.TXT, width="32ch"),
                        wb.fmt("DeviceName", wb.TXT, width="18ch"),
                        wb.fmt("Person", wb.TXT, width="16ch"),
                        wb.fmt("FolderPath", wb.TXT, width="62ch"),
                        wb.fmt("By", wb.TXT, width="16ch"),
                        wb.fmt("Time", wb.DATE),
                    ],
                    labels={"State": "Status", "DeviceName": "Device", "Person": "User", "FolderPath": "File", "By": "Process"},
                    title="Malware and tampering",
                    size=0,
                    excel=True,
                    nodata="No malware or tampering detected.",
                    nodata_style=3,
                    export=[("DeviceName", "PickedDevice", "")],
                ),
                wb.table(
                    "protection web",
                    FLEET
                    + FOUND
                    + """
Guard
| where ActionType !in ("AntivirusDetection", "TamperingAttempt")
| summarize N = count(), Devices = make_set(DeviceName, 4), Last = max(TimeGenerated) by Site = RemoteUrl, Category, ActionType, By = InitiatingProcessFileName
| project State = case(ActionType endswith "Audited", "Audited, not blocked", ActionType endswith "Blocked", "Blocked", "User warned"), Site, Category = replace_regex(Category, "([a-z])([A-Z])", @"\\1 \\2"), By, N, Devices = strcat_array(Devices, ", "), Last
| order by State asc, N desc
""",
                    [
                        wb.icons("State", [("Blocked", "success"), ("Audited, not blocked", "4")], default="2", width="23ch"),
                        wb.fmt("Site", wb.TXT, width="42ch"),
                        wb.fmt("Category", wb.TXT, width="24ch"),
                        wb.fmt("By", wb.TXT, width="16ch"),
                        wb.fmt("N", wb.TXT, width="9ch"),
                        wb.fmt("Devices", wb.TXT, width="34ch"),
                        wb.fmt("Last", wb.DATE),
                    ],
                    labels={"State": "Result", "Site": "Destination", "By": "Process", "N": "Events", "Last": "Last event"},
                    title="Web protection: SmartScreen and network protection",
                    size=0,
                    excel=True,
                    nodata="No web protection events.",
                    nodata_style=3,
                ),
            ],
            visible=wb.when("Tab", "protection"),
        )
    )

    # ---- sensors
    b.add(
        wb.group(
            "sensors",
            [
                wb.chart(
                    "sensors chart",
                    FLEET
                    + COVER
                    + """
Cover | where isnotempty(Reason) | summarize Devices = count() by MachineGroup = iff(isempty(MachineGroup), "No device group", MachineGroup), Reason
""",
                    "categoricalbar",
                    title="Devices by sensor status and device group",
                    size=0,
                    unit=17,
                    width=50,
                    x="MachineGroup",
                    y=["Devices"],
                    group="Reason",
                    series=[
                        ("Healthy", "green"),
                        ("Inactive", "redBright"),
                        ("Impaired communication", "orange"),
                        ("No sensor data", "yellow"),
                        ("Older sensor version", "blue"),
                        ("Not onboarded", "gray"),
                    ],
                ),
                wb.table(
                    "sensors versions",
                    FLEET
                    + COVER
                    + """
Onboarded
| where OSPlatform startswith "Windows" and isnotempty(ClientVersion)
| summarize Devices = count(), Newest = max(TimeGenerated) by ClientVersion
| extend V = parse_version(ClientVersion)
| order by V desc
| project State = iff(ClientVersion == Latest, "Current", "Older"), ClientVersion, Devices, Newest
""",
                    [
                        wb.icons("State", [("Current", "success")], default="2", width="13ch"),
                        wb.fmt("ClientVersion", wb.TXT, width="24ch"),
                        wb.fmt("Devices", wb.BARUNDER, width="16ch", palette="blue", lo=0),
                        wb.fmt("Newest", wb.DATE),
                    ],
                    labels={"State": "Status", "ClientVersion": "Sensor version", "Newest": "Last report"},
                    title="Sensor versions, Windows",
                    size=0,
                    width=50,
                    filter_=False,
                    nodata="No version data.",
                ),
                wb.table(
                    "sensors table",
                    FLEET
                    + COVER
                    + """
Cover
| where Reason !in ("Healthy", "")
| extend Quiet = T0 - TimeGenerated
| project Reason, DeviceName, Person, MachineGroup, OSPlatform, ClientVersion, Seen = TimeGenerated, Quiet = Took(Quiet), Next = case(Reason == "Not onboarded", "Onboard with Intune, Group Policy or a script", Reason == "Inactive", "Check that the device is in use, then offboard or repair", Reason == "Impaired communication", "Check proxy and firewall access to the Defender service", Reason == "No sensor data", "Restart the Sense service", "Install the current update")
| order by case(Reason == "Impaired communication", 0, Reason == "No sensor data", 1, Reason == "Inactive", 2, Reason == "Not onboarded", 3, 4) asc, DeviceName asc
""",
                    [
                        wb.icons("Reason", [("Older sensor version", "info"), ("Not onboarded", "uninitialized")], default="2", width="26ch"),
                        wb.fmt("DeviceName", wb.TXT, width="20ch"),
                        wb.fmt("Person", wb.TXT, width="18ch"),
                        wb.fmt("MachineGroup", wb.TXT, width="20ch"),
                        wb.fmt("OSPlatform", wb.TXT, width="19ch"),
                        wb.fmt("ClientVersion", wb.TXT, width="22ch"),
                        wb.fmt("Seen", wb.DATE, width="20ch"),
                        wb.fmt("Quiet", wb.TXT, width="13ch"),
                        wb.fmt("Next", wb.TXT),
                    ],
                    labels={
                        "Reason": "Status",
                        "DeviceName": "Device",
                        "Person": "User",
                        "MachineGroup": "Device group",
                        "OSPlatform": "Operating system",
                        "ClientVersion": "Sensor version",
                        "Seen": "Last report",
                        "Quiet": "Since last report",
                        "Next": "Next step",
                    },
                    title="Devices that need attention",
                    size=0,
                    excel=True,
                    rows=1000,
                    nodata="All devices are onboarded and report.",
                    nodata_style=3,
                ),
            ],
            visible=wb.when("Tab", "sensors"),
        )
    )
    return b
