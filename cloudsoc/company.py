"""A small fictional company in the cloud: two weeks of ordinary work, then one bad day.

Every line has the same columns as the real table in Microsoft Sentinel. Addresses come from the ranges reserved for documentation.
"""
from __future__ import annotations

import json
import random
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

DOMAIN = "northbank.example"
DAY = datetime(2026, 12, 14, tzinfo=UTC)      # the day of the phishing email of Phishing-Analyzer
SUBSCRIPTION = "11111111-2222-4333-8444-555555555555"
GROUP = f"/subscriptions/{SUBSCRIPTION}/resourcegroups/rg-northbank"
VAULT, STORAGE = f"{GROUP}/providers/microsoft.keyvault/vaults/kv-northbank", f"{GROUP}/providers/microsoft.storage/storageaccounts/stnorthbank"
OFFICE = "192.0.2.10"
PEOPLE = ["sara.amrani", "youssef.benali", "karim.idrissi", "samira.alaoui", "hind.tazi", "omar.fassi", "leila.berrada", "mehdi.chraibi", "nadia.lahlou",
          "anas.kabbaj", "imane.sefrioui", "rachid.bennis", "salma.ziani", "tarik.mansouri", "yasmine.filali", "amine.rahmouni"]
ADMIN = "admin.cloud"
PLACES = {"MA": ("Casablanca", 33.57, -7.59), "FR": ("Paris", 48.86, 2.35), "BR": ("Sao Paulo", -23.55, -46.63), "VN": ("Hanoi", 21.03, 105.85), "RU": ("Moscow", 55.76, 37.62)}
WINDOWS = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
PHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 19_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148"
APPS = {"Office 365 Exchange Online": "00000002-0000-0ff1-ce00-000000000000", "Microsoft Teams": "1fec8e78-bce4-4aaf-ab1b-5451cc387264",
        "Office 365 SharePoint Online": "00000003-0000-0ff1-ce00-000000000000", "Azure Portal": "c44b4083-3bb0-49c1-b47d-974e53cbdf3c",
        "Free PDF Tools": "5f0c2b1e-9d1a-4c55-8a1e-0a5b7c9d1e22", "Microsoft Azure CLI": "04b07795-8ddb-461a-bbee-02f9e1bf7b46", "Azure Active Directory PowerShell": "1b730954-1684-4b17-9a4b-1b1d1b1b1b1b"}
REASONS = {"50126": "Invalid username or password.", "500121": "Authentication failed during strong authentication request.", "50074": "Strong Authentication is required.", "65004": "User declined to consent to access the app."}
OWNER, READER = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635", "acdd72a7-3385-48ef-bd42-f606fba81ae7"


@dataclass
class Scenario:
    id: str
    title: str
    rules: list[str]
    marks: list[str]                       # what must be named in the alert: the account, the address or the resource of this attack
    rows: list[tuple[str, dict]] = field(default_factory=list)      # the first one is the first move of the attacker


def flat(rows) -> list[tuple[str, dict]]:
    return [x for row in rows for x in ([row] if isinstance(row, tuple) and isinstance(row[0], str) else flat(row))]


class Company:
    def __init__(self, seed: int = 7):
        self.random = random.Random(seed)                                                                             # noqa: S311 (not for security)

    def _id(self) -> str:
        return str(uuid.UUID(int=self.random.getrandbits(128), version=4))

    def _home(self, user: str) -> str:
        return f"192.0.2.{100 + PEOPLE.index(user)}" if user in PEOPLE else OFFICE

    # ------------------------------------------------------------ one line of each table

    def sign_in(self, t, user, ip=OFFICE, country="MA", app="Office 365 Exchange Online", result="0", agent=WINDOWS, client="Browser", protocol="none"):
        city, lat, lon = PLACES[country]
        return "SigninLogs", {
            "TimeGenerated": t.isoformat(), "Id": self._id(), "UserPrincipalName": f"{user}@{DOMAIN}", "UserDisplayName": user.replace(".", " ").title(), "UserType": "Member",
            "UserId": str(uuid.uuid5(uuid.NAMESPACE_DNS, user)), "AppDisplayName": app, "AppId": APPS[app], "ResourceDisplayName": app, "IPAddress": ip, "Location": country,
            "LocationDetails": {"city": city, "countryOrRegion": country, "geoCoordinates": {"latitude": lat, "longitude": lon}}, "ClientAppUsed": client, "UserAgent": agent,
            "ResultType": result, "ResultDescription": REASONS.get(result, ""), "AuthenticationProtocol": protocol, "CorrelationId": self._id(),
            "AuthenticationRequirement": "multiFactorAuthentication", "ConditionalAccessStatus": "success" if result == "0" else "failure"}

    def audit(self, t, name, by, target="", kind="User", changes=(), ip=OFFICE, category="UserManagement", reason="", extra=()):
        first = {"id": str(uuid.uuid5(uuid.NAMESPACE_DNS, target)), "displayName": None if kind == "User" else target, "type": kind,
                 "modifiedProperties": [{"displayName": n, "oldValue": o, "newValue": v} for n, o, v in changes]}
        if kind == "User":
            first["userPrincipalName"] = target if "@" in target else f"{target}@{DOMAIN}"
        return "AuditLogs", {
            "TimeGenerated": t.isoformat(), "Id": self._id(), "OperationName": name, "Category": category, "Result": "success", "ResultReason": reason,
            "LoggedByService": "Core Directory", "CorrelationId": self._id(), "AdditionalDetails": [], "TargetResources": [first, *extra],
            "InitiatedBy": {"user": {"id": str(uuid.uuid5(uuid.NAMESPACE_DNS, by)), "userPrincipalName": f"{by}@{DOMAIN}", "ipAddress": ip}}}

    def activity(self, t, operation, by, resource, body=None, ip=OFFICE):
        case, out = self._id(), []
        for n, status in enumerate(("Start", "Success")):
            inside = {"eventCategory": "Administrative", "entity": resource, "message": operation, "hierarchy": SUBSCRIPTION}
            if body and status == "Start":
                inside["requestbody"] = json.dumps(body)
            out.append(("AzureActivity", {
                "TimeGenerated": (t + timedelta(seconds=2 * n)).isoformat(), "OperationNameValue": operation.upper(), "ActivityStatusValue": status, "CategoryValue": "Administrative",
                "Caller": f"{by}@{DOMAIN}", "CallerIpAddress": ip, "ResourceProviderValue": operation.split("/")[0].upper(), "ResourceGroup": "rg-northbank",
                "SubscriptionId": SUBSCRIPTION, "_ResourceId": resource.lower(), "Properties": json.dumps(inside), "CorrelationId": case}))
        return out

    def secret(self, t, name, by, ip=OFFICE):
        return "AZKVAuditLogs", {
            "TimeGenerated": t.isoformat(), "OperationName": "SecretGet", "ResultType": "Success", "ResultSignature": "OK", "HttpStatusCode": 200, "CallerIpAddress": ip,
            "Identity": {"claim": {"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": f"{by}@{DOMAIN}"} if "." in by else {"appid": by}},
            "Id": f"https://kv-northbank.vault.azure.net/secrets/{name}/{self.random.getrandbits(128):032x}", "_ResourceId": VAULT}

    def blob(self, t, key, ip=OFFICE, kind="OAuth", by="", operation="GetBlob"):
        return "StorageBlobLogs", {
            "TimeGenerated": t.isoformat(), "AccountName": "stnorthbank", "OperationName": operation, "AuthenticationType": kind, "StatusCode": "200", "StatusText": "Success",
            "CallerIpAddress": f"{ip}:{self.random.randint(20000, 60000)}", "Uri": f"https://stnorthbank.blob.core.windows.net/{key}", "ObjectKey": f"/stnorthbank/{key}",
            "ResponseBodySize": self.random.randint(20_000, 4_000_000), "RequesterUpn": f"{by}@{DOMAIN}" if by else "", "_ResourceId": STORAGE}

    def mail(self, t, operation, by, values, ip=OFFICE):
        return "OfficeActivity", {
            "TimeGenerated": t.isoformat(), "OfficeWorkload": "Exchange", "Operation": operation, "UserId": f"{by}@{DOMAIN}", "ClientIP": f"{ip}:4413", "ResultStatus": "True",
            "OfficeObjectId": by, "Parameters": json.dumps([{"Name": k, "Value": v} for k, v in values.items()])}

    def lookup(self, t, user, computer, site):
        fields = {"QueryName": site, "QueryStatus": "0", "Image": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "User": f"NORTHBANK\\{user}"}
        inside = "".join(f'<Data Name="{k}">{v}</Data>' for k, v in fields.items())
        return "Event", {
            "TimeGenerated": t.isoformat(), "Computer": computer, "EventLog": "Microsoft-Windows-Sysmon/Operational", "Source": "Microsoft-Windows-Sysmon", "EventID": 22,
            "EventData": f'<DataItem type="System.XmlData"><EventData xmlns="http://schemas.microsoft.com/win/2004/08/events/event">{inside}</EventData></DataItem>'}

    def graph(self, t, user, path, ip=OFFICE, agent=WINDOWS):
        return "MicrosoftGraphActivityLogs", {
            "TimeGenerated": t.isoformat(), "RequestUri": f"https://graph.microsoft.com/v1.0/{path}", "RequestMethod": "GET", "ResponseStatusCode": 200, "IPAddress": ip,
            "UserId": str(uuid.uuid5(uuid.NAMESPACE_DNS, user)), "AppId": APPS["Microsoft Teams"], "UserAgent": agent}

    # ------------------------------------------------------------ ordinary work

    def ordinary(self, days: int = 14) -> list[tuple[str, dict]]:
        """What an honest company writes in its logs, with its usual small mistakes. No rule may react."""
        r, out = self.random, []
        for back in range(days, -1, -1):
            day = DAY - timedelta(days=back)
            week_end = day.weekday() >= 5
            for user in PEOPLE:
                if week_end and r.random() < 0.8:
                    continue
                away = user == "samira.alaoui" and 5 <= back <= 8                  # the director travels to Paris for some days, and flew there
                country = "FR" if away or (user == "omar.fassi" and back % 5 == 0) else "MA"
                ip = "192.0.2.200" if country == "FR" else self._home(user) if r.random() < 0.3 else OFFICE
                if user == "omar.fassi" and back % 5 == 0:
                    country, ip = "MA", OFFICE
                start = day + timedelta(hours=7 if away else 8, minutes=r.randint(0, 80))
                if r.random() < 0.12:                                             # a wrong password, sometimes three
                    out += [self.sign_in(start - timedelta(seconds=20 * n), user, ip, country, result="50126") for n in range(1, r.randint(2, 4))]
                if r.random() < 0.05:                                             # the phone was in another room
                    out.append(self.sign_in(start - timedelta(seconds=9), user, ip, country, result="500121"))
                out += [self.sign_in(start + timedelta(minutes=r.randint(0, 540)), user, ip, country, r.choice(list(APPS)[:3]),
                                     agent=r.choice([WINDOWS, WINDOWS, PHONE]), client=r.choice(["Browser", "Mobile Apps and Desktop clients"])) for _ in range(r.randint(2, 6))]
                out += [self.graph(start + timedelta(minutes=r.randint(0, 500)), user, x, ip) for x in r.sample(["me", "users/7", "me/messages", "groups?$top=5", "me/events"], 2)]
                out += [self.blob(start + timedelta(minutes=r.randint(0, 500)), f"reports/{r.randint(1, 400)}.pdf", by=user) for _ in range(r.randint(0, 12))]
                out += [self.lookup(start + timedelta(minutes=r.randint(0, 500)), user, f"PC-{PEOPLE.index(user) + 1:02}", s)
                        for s in r.sample([f"www.{DOMAIN}", "outlook.office.com", "teams.microsoft.com", "www.wikipedia.org", "news.example"], 3)]
            for hour in range(0, 24, 4):                                          # the website of the bank reads its three secrets
                out += [self.secret(day + timedelta(hours=hour, seconds=n), s, "7f1c2d3e-aaaa-4bbb-8ccc-1234567890ab", "192.0.2.50") for n, s in enumerate(("database", "mail", "cookies"))]
            if week_end:
                continue
            noon = day + timedelta(hours=10, minutes=r.randint(0, 90))
            out.append(self.sign_in(noon, ADMIN, app="Azure Portal"))
            work = [
                lambda t: [self.audit(t, "Update user", ADMIN, r.choice(PEOPLE), changes=[("Department", '["Sales"]', '["Risk"]')])],
                lambda t: [self.audit(t, "Reset password (by admin)", ADMIN, r.choice(PEOPLE))],
                lambda t: [self.audit(t, "Add member to group", ADMIN, r.choice(PEOPLE), changes=[("Group.DisplayName", None, '"Sales"')], category="GroupManagement")],
                lambda t: [self.audit(t, "Add member to role", ADMIN, r.choice(PEOPLE), changes=[("Role.DisplayName", None, '"Reports Reader"')], category="RoleManagement")],
                lambda t: [self.audit(t, "Register device", r.choice(PEOPLE), f"LAPTOP-{r.randint(100, 999)}", "Device", category="Device")],
                lambda t: self.activity(t, "Microsoft.Compute/virtualMachines/write", ADMIN, f"{GROUP}/providers/Microsoft.Compute/virtualMachines/vm-web"),
                lambda t: self.activity(t, "Microsoft.Storage/storageAccounts/listKeys/action", ADMIN, STORAGE),
                lambda t: self.activity(t, "Microsoft.Compute/snapshots/delete", ADMIN, f"{GROUP}/providers/Microsoft.Compute/snapshots/old-{r.randint(1, 99)}"),
                lambda t: self.activity(t, "Microsoft.Authorization/roleAssignments/write", ADMIN, f"{GROUP}/providers/Microsoft.Authorization/roleAssignments/{self._id()}",
                                        {"properties": {"roleDefinitionId": f"/providers/Microsoft.Authorization/roleDefinitions/{READER}", "principalId": self._id()}}),
                lambda t: self.activity(t, "Microsoft.Network/networkSecurityGroups/securityRules/write", ADMIN, f"{GROUP}/providers/Microsoft.Network/networkSecurityGroups/nsg-web/securityRules/office",
                                        {"properties": {"access": "Allow", "direction": "Inbound", "sourceAddressPrefix": f"{OFFICE}/32", "destinationPortRange": "3389"}}),
                lambda t: self.activity(t, "Microsoft.Network/networkSecurityGroups/securityRules/write", ADMIN, f"{GROUP}/providers/Microsoft.Network/networkSecurityGroups/nsg-web/securityRules/website",
                                        {"properties": {"access": "Allow", "direction": "Inbound", "sourceAddressPrefix": "*", "destinationPortRange": "443"}}),
                lambda t: [self.mail(t, "New-InboxRule", r.choice(PEOPLE), {"Name": "Invoices", "SubjectContainsWords": "invoice", "MoveToFolder": "Invoices"})],
                lambda t: [self.mail(t, "Add-MailboxFolderPermission", r.choice(PEOPLE), {"Identity": "team:\\Calendar", "User": r.choice(PEOPLE), "AccessRights": "Editor"})],
                lambda t: [self.mail(t, "Set-Mailbox", ADMIN, {"Identity": r.choice(PEOPLE), "ProhibitSendQuota": "50GB"})],
            ]
            # Each kind of work comes back often, so the storage keys are already known to be read by the administrator
            for n, k in enumerate((back % len(work), (back + 6) % len(work), (back * 5 + 2) % len(work))):
                out += work[k](noon + timedelta(minutes=17 * (n + 1)))
        return out

    # ------------------------------------------------------------ the bad day

    def attacks(self) -> list[Scenario]:
        r, out = self.random, []

        def at(hour, minute=0, second=0):
            return DAY + timedelta(hours=hour, minutes=minute, seconds=second)

        def add(name, title, rules, marks, *rows):
            out.append(Scenario(name, title, rules.split(), marks, flat(rows)))

        thief, robot = "203.0.113.66", "198.51.100.23"
        victim, helper = "sara.amrani", "hind.tazi"

        add("phishing_click", "Phishing link opened at the office", "phishing_link_opened", ["pc-01"],
            self.lookup(at(8, 21), victim, "PC-01", "secure-login.northbank-verify.example"))
        add("stolen_password", "Stolen password used from abroad", "phishing_then_cloud_sign_in impossible_travel new_country", [thief],
            self.sign_in(at(8, 58), victim, thief, "BR"), self.sign_in(at(9, 3), victim, thief, "BR", "Office 365 SharePoint Online"), self.sign_in(at(8, 40), victim))
        add("hidden_mail_rule", "Mailbox rule that hides the answers of the bank", "hidden_mail_rule", [victim, thief],
            self.mail(at(9, 10), "New-InboxRule", victim, {"Name": ".", "SubjectOrBodyContainsWords": "password;security;fraud", "MoveToFolder": "RSS Feeds", "MarkAsRead": "True"}, thief))
        add("mailbox_shared", "Mailbox of the victim opened to another account", "mailbox_opened_to_others", ["former.employee", "fullaccess"],
            self.mail(at(9, 12), "Add-MailboxPermission", victim, {"Identity": victim, "User": "former.employee", "AccessRights": "FullAccess"}, thief))
        add("mail_forwarding", "Emails copied to the attacker", "mail_forwarded_outside", ["collector@mail-drop.example"],
            self.mail(at(9, 14), "Set-Mailbox", victim, {"Identity": victim, "ForwardingSmtpAddress": "smtp:collector@mail-drop.example", "DeliverToMailboxAndForward": "True"}, thief))
        add("consent", "False application accepted by a user", "app_consent", ["free pdf tools"],
            self.audit(at(9, 25), "Consent to application", "nadia.lahlou", "Free PDF Tools", "ServicePrincipal", [("ConsentContext.IsAdminConsent", None, '"False"')], category="ApplicationManagement"))
        add("consent_refused", "The same application, refused by another user", "app_consent_refused", ["salma.ziani"],
            self.sign_in(at(9, 31), "salma.ziani", app="Free PDF Tools", result="65004"))
        add("spray", "One password tried on sixteen accounts", "password_spray", [robot],
            [self.sign_in(at(10, 2, 7 * n), u, robot, "RU", "Microsoft Azure CLI", "50126") for n, u in enumerate(PEOPLE)])
        slow = [f"198.51.100.{100 + n}" for n in range(16)]
        add("slow_spray", "The same, from sixteen addresses", "password_spray_many_addresses", ["azure active directory powershell"],
            [self.sign_in(at(11, 1 + 3 * n), u, slow[n], r.choice(["RU", "VN", "BR"]), "Azure Active Directory PowerShell", "50126") for n, u in enumerate(PEOPLE)])
        add("guessing", "Password guessed", "password_guessing password_found", ["rachid.bennis"],
            [self.sign_in(at(12, 4, 9 * n), "rachid.bennis", "198.51.100.77", "VN", result="50126") for n in range(14)],
            self.sign_in(at(12, 7), "rachid.bennis", "198.51.100.77", "VN"))
        add("mfa_fatigue", "Seven MFA requests, then one accepted", "mfa_fatigue", [helper, '"approved": true'],
            [self.sign_in(at(12, 30 + n), helper, thief, "BR", "Azure Portal", "500121") for n in range(7)], self.sign_in(at(12, 38), helper, thief, "BR", "Azure Portal"))
        add("mfa_scan", "Search for an application without MFA", "mfa_gap_scan", ["mehdi.chraibi"],
            [self.sign_in(at(13, 2, 11 * n), "mehdi.chraibi", robot, "RU", a, "50074", agent=f"{PHONE} v{n}") for n, a in enumerate(APPS) if "PDF" not in a])
        add("device_code", "Device code accepted", "device_code_sign_in", ["imane.sefrioui"],
            self.sign_in(at(13, 20), "imane.sefrioui", "198.51.100.90", "FR", "Microsoft Azure CLI", client="Mobile Apps and Desktop clients", protocol="deviceCode"))
        add("old_protocol", "Mailbox opened with IMAP", "old_protocol_sign_in", ["tarik.mansouri"],
            self.sign_in(at(13, 31), "tarik.mansouri", "198.51.100.91", "VN", client="IMAP4", agent="BAV2ROPC"))

        add("directory", "Directory read to find a way to an administrator", "directory_read_in_bulk", [thief, "azurehound"],
            [self.graph(at(13, 45, n), helper, f"{x}?$top=999", thief, "azurehound/v2.4.1") for n, x in enumerate(("users", "groups", "applications", "servicePrincipals", "devices", "directoryRoles"))])
        add("global_admin", "Stolen account becomes global administrator", "admin_role_given", ["global administrator", victim],
            self.audit(at(14, 0), "Add member to role", helper, victim, changes=[("Role.ObjectID", None, '"x"'), ("Role.DisplayName", None, '"Global Administrator"')], ip=thief, category="RoleManagement"))
        add("mfa_off", "MFA switched off for the director", "mfa_removed", ["samira.alaoui"],
            self.audit(at(14, 6), "Disable Strong Authentication", victim, "samira.alaoui", ip=thief))
        add("mfa_new", "Phone of the attacker added", "mfa_method_added", [victim],
            self.audit(at(14, 9), "User registered security info", victim, victim, ip=thief, reason="User registered Authenticator App with Notification and Code"))
        add("policy", "Access policy deleted", "protection_weakened", ["require mfa for all users"],
            self.audit(at(14, 14), "Delete conditional access policy", victim, "Require MFA for all users", "Policy", ip=thief, category="Policy"))
        add("federation", "Sign-in of the domain given to another server", "federation_changed", ["backup.northbank.example"],
            self.audit(at(14, 21), "Set domain authentication", victim, "backup.northbank.example", "Domain", [("LiveType", '["Managed"]', '["Federated"]')], thief, "DirectoryManagement"))
        add("app_secret", "Secret added to the payment application", "app_secret_added", ["payments"],
            self.audit(at(14, 30), "Update application – Certificates and secrets management ", victim, "Payments", "Application",
                       [("KeyDescription", "[]", '["[KeyIdentifier=1,KeyType=Password,KeyUsage=Verify,DisplayName=backup]"]')], thief, "ApplicationManagement"))
        add("app_request", "The application asks to read every mailbox", "app_permission_requested", ["payments", "mail.read"],
            self.audit(at(14, 33), "Update application", victim, "Payments", "Application", [("RequiredResourceAccess", "[]", '[{"RequiredAppPermissions":[{"EntitlementId":"810c84a8-4a9e-49e6-bf7d-12d183f40d01"}]}]')],
                       thief, "ApplicationManagement"))
        add("app_permission", "The application can now read every mailbox", "app_powerful_permission", ["mail.read", "payments"],
            self.audit(at(14, 36), "Add app role assignment to service principal", victim, "Microsoft Graph", "ServicePrincipal", [("AppRole.Value", None, '"Mail.Read"')], thief,
                       "ApplicationManagement", extra=[{"id": "p", "displayName": "Payments", "type": "ServicePrincipal", "modifiedProperties": []}]))
        add("app_owners", "Owner of four applications", "app_owner_added", [victim],
            [self.audit(at(14, 41, n), "Add owner to application", victim, a, "Application", ip=thief, category="ApplicationManagement") for n, a in enumerate(("Payments", "Cards", "Loans", "Website"))])
        add("many_apps", "Five new applications", "many_apps_created", [victim],
            [self.audit(at(14, 47, 5 * n), "Add service principal", victim, f"sync-{n}", "ServicePrincipal", ip=thief, category="ApplicationManagement") for n in range(5)])
        add("many_devices", "Five devices registered", "many_devices_joined", ["youssef.benali"],
            [self.audit(at(14, 52, 8 * n), "Register device", "youssef.benali", f"DESKTOP-{n}{n}{n}", "Device", ip=robot, category="Device") for n in range(5)])
        add("old_account", "Old account opened again", "account_reopened", ["former.employee"],
            self.audit(at(15, 1), "Enable account", victim, "former.employee", ip=thief), self.audit(at(15, 4), "Reset password (by admin)", victim, "former.employee", ip=thief))
        add("identity_link", "Cloud account linked to another identity", "account_link_changed", ["leila.berrada"],
            self.audit(at(15, 10), "Update user", victim, "leila.berrada", changes=[("SourceAnchor", "[]", '["bm90LW1pbmU="]')], ip=thief))
        add("guest", "Outsider invited", "guest_invited", ["friend@mail-drop.example"],
            self.audit(at(15, 15), "Invite external user", victim, "friend@mail-drop.example", ip=thief))

        add("owner", "Control of the Azure subscription", "owner_given", ["owner", victim],
            self.activity(at(16, 0), "Microsoft.Authorization/roleAssignments/write", victim, f"/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleAssignments/{self._id()}",
                          {"Id": self._id(), "Properties": {"PrincipalId": self._id(), "RoleDefinitionId": f"/providers/Microsoft.Authorization/roleDefinitions/{OWNER}"}}, thief))
        add("logs_off", "Logs of the vault switched off", "logs_switched_off", ["kv-northbank"],
            self.activity(at(16, 7), "Microsoft.Insights/diagnosticSettings/delete", victim, f"{VAULT}/providers/Microsoft.Insights/diagnosticSettings/to-sentinel", ip=thief))
        add("port", "Remote desktop opened to the Internet", "port_opened_to_internet", ["nsg-web"],
            self.activity(at(16, 13), "Microsoft.Network/networkSecurityGroups/securityRules/write", victim, f"{GROUP}/providers/Microsoft.Network/networkSecurityGroups/nsg-web/securityRules/tmp",
                          {"properties": {"access": "Allow", "direction": "Inbound", "sourceAddressPrefix": "*", "destinationPortRanges": ["80", "3380-3400"]}}, thief))
        add("run_command", "Script sent to the web server", "command_on_machine", ["vm-web"],
            self.activity(at(16, 20), "Microsoft.Compute/virtualMachines/runCommand/action", victim, f"{GROUP}/providers/Microsoft.Compute/virtualMachines/vm-web", ip=thief))
        add("automation", "Automatic task left behind", "automation_created", ["aa-sync"],
            self.activity(at(16, 28), "Microsoft.Automation/automationAccounts/runbooks/write", victim, f"{GROUP}/providers/Microsoft.Automation/automationAccounts/aa-sync/runbooks/sync", ip=thief))
        add("storage_keys", "Keys of the storage read", "storage_keys_read", [victim],
            self.activity(at(16, 35), "Microsoft.Storage/storageAccounts/listKeys/action", victim, STORAGE, ip=thief))
        add("vault", "Twelve secrets read from the vault", "secrets_read_in_bulk", [victim],
            [self.secret(at(16, 41, 3 * n), f"secret-{n:02}", victim, thief) for n in range(12)])
        add("download", "Client files downloaded with the key", "files_taken_in_bulk", [thief],
            [self.blob(at(17, 2, n // 3), f"clients/{n}.pdf", thief, "AccountKey") for n in range(160)])
        add("public_files", "Public container found by a robot", "files_open_to_everybody", [robot],
            self.blob(at(17, 20), "public?restype=container&comp=list", robot, "Anonymous", operation="ListBlobs"),
            [self.blob(at(17, 20, 4 * n), f"public/{n}.xlsx", robot, "Anonymous") for n in range(1, 6)])
        add("destruction", "Everything deleted", "mass_deletion", [victim],
            [self.activity(at(18, 0, 9 * n), f"Microsoft.Compute/{k}/delete", victim, f"{GROUP}/providers/Microsoft.Compute/{k}/{k}-{n}", ip=thief)
             for n, k in enumerate(("virtualMachines", "disks", "snapshots", "disks", "snapshots", "images"))])
        return out
