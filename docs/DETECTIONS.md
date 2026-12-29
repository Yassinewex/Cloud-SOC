# All the rules

This page is written by `python -m cloudsoc build`. Each rule is a file in [`rules`](../rules), with its KQL query.

- [Accounts and applications](#accounts-and-applications): 27 rules
- [Azure resources](#azure-resources): 7 rules
- [Data](#data): 3 rules
- [Emails](#emails): 3 rules
- [From the office to the cloud](#from-the-office-to-the-cloud): 2 rules
- [Windows servers of the company](#windows-servers-of-the-company): 45 rules

## Accounts and applications

Entra ID: who signs in, from where, and who receives new rights.

### Access policy changed or deleted

**High** · [T1556.009](https://attack.mitre.org/techniques/T1556/009/) [T1562](https://attack.mitre.org/techniques/T1562/) · reads `AuditLogs` · [query](../rules/identity/protection_weakened.yaml)

A conditional access policy was deleted or changed, or users can again accept risky applications. This opens the door for the next step.

**What to do.** Compare with the policy before. Put it back if nobody announced the change.

**Tested with.** Access policy deleted; Protection against risky applications switched off (real recording).

### Account linked to another identity

**High** · [T1098](https://attack.mitre.org/techniques/T1098/) · reads `AuditLogs` · [query](../rules/identity/account_link_changed.yaml)

The hidden identifier that links a cloud account to a local account was changed by hand, or a guest became a member. Both can give an outsider the rights of an employee.

**What to do.** Put the old value back. Treat the administrator account that did it as stolen until they confirm.

**Tested with.** Cloud account linked to another identity; Guest changed into a member (real recording); Hidden identifier changed (real recording).

### Application receives a powerful permission

**High** · [T1098.003](https://attack.mitre.org/techniques/T1098/003/) · reads `AuditLogs` · [query](../rules/identity/app_powerful_permission.yaml)

An application can now read every mailbox, or change roles and other applications, without any user.

**What to do.** Check why the application needs it. If there is no reason, remove the permission and the secrets of the application.

**Tested with.** The application can now read every mailbox; Permission taken without consent (real recording); Application that raises its own rights (real recording).

### MFA removed from an account

**High** · [T1556.006](https://attack.mitre.org/techniques/T1556/006/) · reads `AuditLogs` · [query](../rules/identity/mfa_removed.yaml)

MFA was switched off for a user. From now on, the password alone is enough.

**What to do.** Turn MFA on again now. Ask the administrator who did it, then read the sign-ins of the user.

**Tested with.** MFA switched off for the director; MFA switched off (real recording).

### Many MFA requests refused

**High** · [T1621](https://attack.mitre.org/techniques/T1621/) · reads `SigninLogs` · [query](../rules/identity/mfa_fatigue.yaml)

Someone who already has the password sends MFA requests again and again, and hopes that the user will accept one to make it stop.

**What to do.** The password is known by the attacker: change it. If Approved is true, close every session too. Ask the user to refuse requests they did not start.

**Tested with.** Seven MFA requests, then one accepted; Many MFA requests refused (real recording); Many MFA requests without answer (real recording).

### Many addresses try many accounts

**High** · [T1110.003](https://attack.mitre.org/techniques/T1110/003/) · reads `SigninLogs` · [query](../rules/identity/password_spray_many_addresses.yaml)

Wrong passwords arrive from many addresses on many accounts, one or two each. The attacker changes address so that no single one looks suspicious.

**What to do.** Look at what the attempts have in common (application, browser, country) and block that. Turn on MFA for the accounts named here.

**Tested with.** The same, from sixteen addresses; Password spray from many addresses (real recording).

### Old account opened again with a new password

**High** · [T1098](https://attack.mitre.org/techniques/T1098/) · reads `AuditLogs` · [query](../rules/identity/account_reopened.yaml)

A disabled account was enabled, and its password changed by an administrator, within an hour. Old accounts are a quiet way in: nobody looks at them.

**What to do.** Ask the administrator. If they did not do it, disable the account again and treat the administrator account as stolen.

**Tested with.** Old account opened again; Old account opened again (real recording).

### One address tries many accounts

**High** · [T1110.003](https://attack.mitre.org/techniques/T1110/003/) · reads `SigninLogs` · [query](../rules/identity/password_spray.yaml)

The same address tries wrong passwords on many different accounts. This is slower for each account, so that no account is locked.

**What to do.** Block the address. Look for a successful sign-in from it, and change the password of that account first.

**Tested with.** One password tried on sixteen accounts; Password spray from many addresses (real recording); Password spray from one address (real recording).

### Password found after several attempts

**High** · [T1110](https://attack.mitre.org/techniques/T1110/) [T1078.004](https://attack.mitre.org/techniques/T1078/004/) · reads `SigninLogs` · [query](../rules/identity/password_found.yaml)

An address failed several times on an account, then entered. The attacker probably has the password.

**What to do.** Close the sessions of the account and change its password now. Then read everything this address did.

**Tested with.** Password guessed.

### Powerful role given

**High** · [T1098.003](https://attack.mitre.org/techniques/T1098/003/) · reads `AuditLogs` · [query](../rules/identity/admin_role_given.yaml)

An account or an application receives a role that can control the whole organisation, such as Global Administrator.

**What to do.** Ask the person who gave the role. If they did not do it, remove the role, then treat both accounts as stolen.

**Tested with.** Stolen account becomes global administrator; Global administrator role given (real recording); Powerful role given (real recording); Powerful role activated (PIM) (real recording); Powerful role given to an application (real recording); Application that raises its own rights (real recording).

### Sign-in of a domain moved elsewhere

**High** · [T1484.002](https://attack.mitre.org/techniques/T1484/002/) · reads `AuditLogs` · [query](../rules/identity/federation_changed.yaml)

The sign-in of a domain was given to another server. Whoever owns that server can sign in as anybody.

**What to do.** This is one of the most serious alerts. Check the federation settings of the domain now, and close every administrator session if the change is unknown.

**Tested with.** Sign-in of the domain given to another server; New federated domain (real recording).

### Two distant places in too little time

**High** · [T1078.004](https://attack.mitre.org/techniques/T1078/004/) · reads `SigninLogs` · [query](../rules/identity/impossible_travel.yaml)

The same account enters from two distant places, faster than a plane could fly between them.

**What to do.** Ask the user where they are, and if they use a VPN. If the second place is not theirs, close the sessions and change the password.

**Tested with.** Stolen password used from abroad; One account, several addresses (real recording); Session used from two places (real recording).

### Application allowed to read data

**Medium** · [T1528](https://attack.mitre.org/techniques/T1528/) · reads `AuditLogs` · [query](../rules/identity/app_consent.yaml)

A user, or an administrator for everybody, allowed an application to read their data. Attackers publish false applications for this: no password is needed, and MFA does not help.

**What to do.** Open the application in Entra ID: who published it, and what can it read? If it is unknown, remove the consent and delete the application. If Microsoft blocked it, warn the user.

**Tested with.** False application accepted by a user; Consent given for the whole company (real recording); Risky application blocked by Microsoft (real recording); Risky application accepted by the user (real recording).

### Application asks for a powerful permission

**Medium** · [T1098.003](https://attack.mitre.org/techniques/T1098/003/) · reads `AuditLogs` · [query](../rules/identity/app_permission_requested.yaml)

A powerful permission was added to the list that an application asks for. Nothing is given yet, it still needs the consent of an administrator. This is the step before.

**What to do.** Ask the owner of the application why it is needed, before anybody accepts it.

**Tested with.** The application asks to read every mailbox; Powerful permission requested by an application (real recording).

### Many applications created

**Medium** · [T1136.003](https://attack.mitre.org/techniques/T1136/003/) · reads `AuditLogs` · [query](../rules/identity/many_apps_created.yaml)

One account creates several applications in an hour. Each one is an identity that can sign in without MFA.

**What to do.** Ask why. Delete the applications that nobody claims.

**Tested with.** Five new applications; Many applications created (real recording).

### Many devices registered by one user

**Medium** · [T1098.005](https://attack.mitre.org/techniques/T1098/005/) · reads `AuditLogs` · [query](../rules/identity/many_devices_joined.yaml)

One account registers several devices in a day. A registered device can be trusted by the rules that protect the applications.

**What to do.** Delete the devices that the user does not own, then close the sessions of the account.

**Tested with.** Five devices registered; Many devices registered (real recording).

### New owner for several applications

**Medium** · [T1098](https://attack.mitre.org/techniques/T1098/) · reads `AuditLogs` · [query](../rules/identity/app_owner_added.yaml)

The owner of an application can create secrets for it. Here one account made itself, or another account, owner of several applications.

**What to do.** Ask why. If there is no reason, remove the owners and look for new secrets on these applications.

**Tested with.** Owner of four applications; Owner added to an application (real recording).

### New password for an application

**Medium** · [T1098.001](https://attack.mitre.org/techniques/T1098/001/) · reads `AuditLogs` · [query](../rules/identity/app_secret_added.yaml)

A secret, a certificate or an external identity was added to an application. An attacker does this to come back later without any user account, and without MFA.

**What to do.** Ask the owner of the application. If nobody knows, delete the new secret, then read what the application did since.

**Tested with.** Secret added to the payment application; External identity added to an application (real recording); Secret added to an application (real recording).

### One account tried on many applications

**Medium** · [T1078.004](https://attack.mitre.org/techniques/T1078/004/) · reads `SigninLogs` · [query](../rules/identity/mfa_gap_scan.yaml)

The same account is tried on several applications, with several kinds of device, in a few minutes. Tools such as MFASweep do this to find an application that does not ask for MFA.

**What to do.** The password is known by the attacker: change it. Check that no conditional access rule leaves an application without MFA.

**Tested with.** Search for an application without MFA; Search for an application without MFA (real recording).

### Password guessing on one account

**Medium** · [T1110.001](https://attack.mitre.org/techniques/T1110/001/) · reads `SigninLogs` · [query](../rules/identity/password_guessing.yaml)

Many wrong passwords for the same account in a few minutes.

**What to do.** Ask the user if it was them. If not, block the address and check that the account has MFA.

**Tested with.** Password guessed; Password guessing (real recording).

### Sign-in with a device code

**Medium** · [T1528](https://attack.mitre.org/techniques/T1528/) · reads `SigninLogs` · [query](../rules/identity/device_code_sign_in.yaml)

This sign-in is made for televisions and command lines. Attackers send the code by email: the user types it on the real Microsoft page, and the attacker is signed in.

**What to do.** Ask the user if they typed a code, and where it came from. If they do not know, close the sessions. Block device codes with conditional access if nobody needs them.

**Tested with.** Device code accepted; Sign-in with a device code (real recording).

### Sign-in with an old protocol

**Medium** · [T1078.004](https://attack.mitre.org/techniques/T1078/004/) · reads `SigninLogs` · [query](../rules/identity/old_protocol_sign_in.yaml)

POP, IMAP and SMTP cannot ask for MFA. An attacker who has the password uses them to avoid it.

**What to do.** Check that the user really has an old mail program. Then block old protocols for everybody with conditional access.

**Tested with.** Mailbox opened with IMAP.

### Whole directory read

**Medium** · [T1087.004](https://attack.mitre.org/techniques/T1087/004/) [T1069.003](https://attack.mitre.org/techniques/T1069/003/) · reads `MicrosoftGraphActivityLogs` · [query](../rules/identity/directory_read_in_bulk.yaml)

One identity lists the users, the groups, the roles, the applications and the devices in a few minutes. Tools such as AzureHound do this to find the shortest way to an administrator.

**What to do.** Ask the person. If it was not them, close their sessions and change the password. Look for new roles and new secrets in the next hours.

**Tested with.** Directory read to find a way to an administrator; Directory read with AzureHound (real recording).

### Application refused by a user

**Low** · [T1528](https://attack.mitre.org/techniques/T1528/) · reads `SigninLogs` · [query](../rules/identity/app_consent_refused.yaml)

A user saw the page of an application that asks for their data, and said no. If several people see the same page, someone is sending it to the company.

**What to do.** Thank the user, and look for the email that brought them there: other people may have accepted.

**Tested with.** The same application, refused by another user; Risky application refused by the user (real recording).

### New way to pass MFA

**Low** · [T1098.005](https://attack.mitre.org/techniques/T1098/005/) [T1556.006](https://attack.mitre.org/techniques/T1556/006/) · reads `AuditLogs` · [query](../rules/identity/mfa_method_added.yaml)

A phone, an application or a temporary pass was added to an account. An attacker who entered once does this to enter again.

**What to do.** Normal for a new employee or a new phone. If the user did not do it, remove the method, close the sessions and change the password.

**Tested with.** Phone of the attacker added; New MFA method (real recording); New MFA method for another user (real recording); Temporary access pass created (real recording).

### Sign-in from a new country

**Low** · [T1078.004](https://attack.mitre.org/techniques/T1078/004/) · reads `SigninLogs` · [query](../rules/identity/new_country.yaml)

An account enters from a country that it has not used in the last two weeks.

**What to do.** Often a holiday or a VPN. Look for a second alert on the same account before calling the user.

**Tested with.** Stolen password used from abroad; One account, several addresses (real recording).

### Guest invited

**Informational** · [T1136.003](https://attack.mitre.org/techniques/T1136/003/) · reads `AuditLogs` · [query](../rules/identity/guest_invited.yaml)

A person from outside was invited in the organisation.

**What to do.** Usually normal. Check that the person who invited knows the guest.

**Tested with.** Outsider invited; Outsider invited (real recording).


## Azure resources

What is created, changed or deleted in the subscription.

### Control of the subscription given

**High** · [T1098.003](https://attack.mitre.org/techniques/T1098/003/) · reads `AzureActivity` · [query](../rules/azure/owner_given.yaml)

Someone received the Owner or User Access Administrator role in Azure, or a global administrator took control of every subscription.

**What to do.** Ask the person who gave it. If they did not, remove the role assignment and close their sessions.

**Tested with.** Control of the Azure subscription.

### Logs or alerts switched off

**High** · [T1562.008](https://attack.mitre.org/techniques/T1562/008/) · reads `AzureActivity` · [query](../rules/azure/logs_switched_off.yaml)

Someone deleted the settings that send the logs, the place where they are kept, or a detection rule. Attackers do this first, so that nobody sees the rest.

**What to do.** Put the setting back now. Everything this account did in the last day is suspicious.

**Tested with.** Logs of the vault switched off.

### Many resources deleted

**High** · [T1485](https://attack.mitre.org/techniques/T1485/) · reads `AzureActivity` · [query](../rules/azure/mass_deletion.yaml)

One account deletes several resources in a few minutes. This can be an attacker who destroys everything, or a script with a mistake.

**What to do.** Close the sessions of the account. Restore what can be restored: Key Vault and storage keep deleted items for some days.

**Tested with.** Everything deleted.

### Remote access opened to the whole Internet

**High** · [T1562.007](https://attack.mitre.org/techniques/T1562/007/) · reads `AzureActivity` · [query](../rules/azure/port_opened_to_internet.yaml)

A network rule lets any address reach the remote access port of a machine (RDP, SSH, WinRM) or every port. Robots find it in minutes.

**What to do.** Close the rule. Look at the sign-ins on the machine since it was opened. Use Azure Bastion or a VPN instead.

**Tested with.** Remote desktop opened to the Internet.

### Command sent to a virtual machine from the portal

**Medium** · [T1651](https://attack.mitre.org/techniques/T1651/) · reads `AzureActivity` · [query](../rules/azure/command_on_machine.yaml)

The Azure portal can run a script on a machine with full rights, without any password of that machine.

**What to do.** Ask the administrator what they ran. If nobody knows, isolate the machine and read its events.

**Tested with.** Script sent to the web server.

### Storage keys read by a new account

**Medium** · [T1552](https://attack.mitre.org/techniques/T1552/) · reads `AzureActivity` · [query](../rules/azure/storage_keys_read.yaml)

These keys open every file of the storage, and nobody can see who uses them. This account had not read them in the last two weeks.

**What to do.** Ask the person. If it was not them, renew both keys at once, then read the storage logs.

**Tested with.** Keys of the storage read.

### New automatic task in Azure

**Low** · [T1648](https://attack.mitre.org/techniques/T1648/) · reads `AzureActivity` · [query](../rules/azure/automation_created.yaml)

An automation account, a script or a web address that starts it was created. It can keep acting after the attacker has lost the account.

**What to do.** Read the script. If nobody knows it, delete it and look at what the account created around the same time.

**Tested with.** Automatic task left behind; Runbook created in Azure Automation (real recording); Web address that starts a runbook (real recording); Automation account created (real recording).


## Data

Secrets of the vault and files of the storage.

### Files read without any sign-in

**High** · [T1530](https://attack.mitre.org/techniques/T1530/) · reads `StorageBlobLogs` · [query](../rules/data/files_open_to_everybody.yaml)

Someone outside read files of the storage without giving a name or a key. The container is public.

**What to do.** Close public access on the storage account. List what was read, and tell the owner of the data.

**Tested with.** Public container found by a robot.

### Many secrets read from the vault

**High** · [T1555.006](https://attack.mitre.org/techniques/T1555/006/) · reads `AZKVAuditLogs` · [query](../rules/data/secrets_read_in_bulk.yaml)

One identity reads many different secrets in a few minutes. An application only reads the few that it needs.

**What to do.** Renew every secret listed here. Close the sessions of the identity.

**Tested with.** Twelve secrets read from the vault.

### Many files downloaded

**Medium** · [T1530](https://attack.mitre.org/techniques/T1530/) · reads `StorageBlobLogs` · [query](../rules/data/files_taken_in_bulk.yaml)

One address downloads many files from the storage in an hour, with a key, a link or an account.

**What to do.** Find who it is: RequesterUpn if there is one, otherwise the key or the link. Renew the keys if nobody knows.

**Tested with.** Client files downloaded with the key.


## Emails

Microsoft 365: what an attacker does after entering a mailbox.

### Mailbox or company emails sent elsewhere

**High** · [T1114.003](https://attack.mitre.org/techniques/T1114/003/) · reads `OfficeActivity` · [query](../rules/mail/mail_forwarded_outside.yaml)

A setting now sends a copy of the emails of a user, or of the whole company, to another address.

**What to do.** Remove the forwarding. Ask the administrator, then close the sessions of the account that did it.

**Tested with.** Emails copied to the attacker; Mailbox forwarded (real recording); Emails of the company forwarded (real recording).

### Mailbox rule that hides or forwards emails

**High** · [T1564.008](https://attack.mitre.org/techniques/T1564/008/) [T1114.003](https://attack.mitre.org/techniques/T1114/003/) · reads `OfficeActivity` · [query](../rules/mail/hidden_mail_rule.yaml)

A rule sends emails outside, deletes them, or moves them to a folder that nobody reads. After entering a mailbox, attackers do this to steal emails and to hide the answers.

**What to do.** Delete the rule. Close the sessions of the user and change their password. Read the emails sent since then.

**Tested with.** Mailbox rule that hides the answers of the bank; Emails forwarded by a mailbox rule (real recording); Mailbox rule that hides emails (real recording).

### Mailbox opened to other people

**Medium** · [T1098.002](https://attack.mitre.org/techniques/T1098/002/) [T1114.002](https://attack.mitre.org/techniques/T1114/002/) · reads `OfficeActivity` · [query](../rules/mail/mailbox_opened_to_others.yaml)

Someone can now read the emails of another person, or everybody can read a folder. An attacker does this to keep reading after the password is changed.

**What to do.** Ask the owner of the mailbox. If they did not want it, remove the permission and close the sessions of the account that gave it.

**Tested with.** Mailbox of the victim opened to another account; Folder of a mailbox opened to others (real recording); Inbox opened to everybody (real recording).


## From the office to the cloud

One attack seen in two places. These rules need the phishing list of [Phishing-Analyzer](https://github.com/Yassinewex/Phishing-Analyzer).

### Phishing link opened on a computer

**High** · [T1566.002](https://attack.mitre.org/techniques/T1566/002/) · reads `Event` · [query](../rules/linked/phishing_link_opened.yaml)

A computer of the company opened a site named in a phishing email. The list of sites comes from Phishing-Analyzer.

**What to do.** Ask the user what they typed on the page. Change their password and close their sessions.

**Tested with.** Phishing link opened at the office.

### Phishing link opened, then sign-in from an unknown address

**High** · [T1566.002](https://attack.mitre.org/techniques/T1566/002/) [T1078.004](https://attack.mitre.org/techniques/T1078/004/) · reads `Event`, `SigninLogs` · [query](../rules/linked/phishing_then_cloud_sign_in.yaml)

A user opened a phishing link on their computer. In the following day, their cloud account was used from an address that it had never used before. The password was probably stolen.

**What to do.** This is an incident, not a doubt. Close the sessions, change the password, then follow this address in every log.

**Tested with.** Stolen password used from abroad.


## Windows servers of the company

The rules of [Detection-Lab](https://github.com/Yassinewex/Detection-Lab), translated to KQL. Each one is tested there with a real attack on Windows Server 2022 and 2025.

| Rule | Level | ATT&CK |
|---|---|---|
| [account added to the administrators](../rules/local/added_to_administrators.yaml) | High | [T1098.007](https://attack.mitre.org/techniques/T1098/007/) |
| [administrator prompt bypassed](../rules/local/uac_bypass_registry.yaml) | High | [T1548.002](https://attack.mitre.org/techniques/T1548/002/) |
| [code injected into another program](../rules/local/code_injected.yaml) | High | [T1055](https://attack.mitre.org/techniques/T1055/) |
| [disk read directly by PowerShell](../rules/local/raw_disk_read.yaml) | High | [T1003.003](https://attack.mitre.org/techniques/T1003/003/) [T1006](https://attack.mitre.org/techniques/T1006/) |
| [document or script file starts a command line](../rules/local/document_or_script_starts_shell.yaml) | High | [T1566.001](https://attack.mitre.org/techniques/T1566/001/) [T1204.002](https://attack.mitre.org/techniques/T1204/002/) |
| [event log cleared](../rules/local/event_log_cleared.yaml) | High | [T1070.001](https://attack.mitre.org/techniques/T1070/001/) |
| [event logging stopped with the MiniNt key](../rules/local/logging_stopped_minint.yaml) | High | [T1685.001](https://attack.mitre.org/techniques/T1685/001/) |
| [event logging turned off](../rules/local/logging_disabled.yaml) | High | [T1685.001](https://attack.mitre.org/techniques/T1685/001/) |
| [existing service told to run something else](../rules/local/service_changed.yaml) | High | [T1543.003](https://attack.mitre.org/techniques/T1543/003/) |
| [file downloaded with a Windows tool](../rules/local/download_with_windows_tool.yaml) | High | [T1105](https://attack.mitre.org/techniques/T1105/) [T1197](https://attack.mitre.org/techniques/T1197/) |
| [folder hidden from the antivirus](../rules/local/defender_exclusion.yaml) | High | [T1562](https://attack.mitre.org/techniques/T1562/) |
| [hidden task in WMI](../rules/local/wmi_subscription.yaml) | High | [T1546.003](https://attack.mitre.org/techniques/T1546/003/) |
| [kerberos traffic from an unusual program](../rules/local/kerberos_from_unusual_program.yaml) | High | [T1558](https://attack.mitre.org/techniques/T1558/) [T1550.003](https://attack.mitre.org/techniques/T1550/003/) |
| [lSASS opened by an unknown program (Security log)](../rules/local/lsass_handle.yaml) | High | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) |
| [memory of LSASS read by another program](../rules/local/lsass_memory_access.yaml) | High | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) |
| [new service that runs a command](../rules/local/service_runs_command.yaml) | High | [T1543.003](https://attack.mitre.org/techniques/T1543/003/) [T1569.002](https://attack.mitre.org/techniques/T1569/002/) |
| [password data copied from the domain controller (DCSync)](../rules/local/dcsync.yaml) | High | [T1003.006](https://attack.mitre.org/techniques/T1003/006/) |
| [password database copied](../rules/local/password_database_copy.yaml) | High | [T1003.002](https://attack.mitre.org/techniques/T1003/002/) [T1003.003](https://attack.mitre.org/techniques/T1003/003/) |
| [password database read in the registry](../rules/local/sam_registry_read.yaml) | High | [T1003.002](https://attack.mitre.org/techniques/T1003/002/) |
| [password protection of the network weakened](../rules/local/ntlm_weakened.yaml) | High | [T1003](https://attack.mitre.org/techniques/T1003/) |
| [powerShell downloads code and runs it](../rules/local/powershell_download.yaml) | High | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) [T1105](https://attack.mitre.org/techniques/T1105/) |
| [recording of events reduced](../rules/local/audit_policy_reduced.yaml) | High | [T1685.001](https://attack.mitre.org/techniques/T1685/001/) |
| [same address tries many accounts](../rules/local/password_spray_burst.yaml) | High | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) |
| [saved passwords read by a script](../rules/local/saved_passwords_read.yaml) | High | [T1555.004](https://attack.mitre.org/techniques/T1555/004/) |
| [script added to the user's sign-in](../rules/local/logon_script.yaml) | High | [T1037.001](https://attack.mitre.org/techniques/T1037/001/) |
| [trusted Windows tool runs an unknown file](../rules/local/trusted_tool_runs_file.yaml) | High | [T1218.002](https://attack.mitre.org/techniques/T1218/002/) [T1218.003](https://attack.mitre.org/techniques/T1218/003/) [T1218.004](https://attack.mitre.org/techniques/T1218/004/) [T1127.001](https://attack.mitre.org/techniques/T1127/001/) |
| [windows backups deleted](../rules/local/backups_deleted.yaml) | High | [T1490](https://attack.mitre.org/techniques/T1490/) |
| [windows tool used to run outside code](../rules/local/windows_tool_runs_remote_code.yaml) | High | [T1218.005](https://attack.mitre.org/techniques/T1218/005/) [T1218.010](https://attack.mitre.org/techniques/T1218/010/) [T1220](https://attack.mitre.org/techniques/T1220/) |
| [event log cleared (other than Security)](../rules/local/other_log_cleared.yaml) | Medium | [T1070.001](https://attack.mitre.org/techniques/T1070/001/) |
| [excel or Word started by another program (DCOM)](../rules/local/office_started_remotely.yaml) | Medium | [T1021.003](https://attack.mitre.org/techniques/T1021/003/) |
| [firewall opened from the command line](../rules/local/firewall_opened.yaml) | Medium | [T1686.003](https://attack.mitre.org/techniques/T1686/003/) |
| [new local account](../rules/local/new_local_account.yaml) | Medium | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) |
| [new service with a program copied into the Windows folder](../rules/local/service_in_windows_folder.yaml) | Medium | [T1543.003](https://attack.mitre.org/techniques/T1543/003/) [T1569.002](https://attack.mitre.org/techniques/T1569/002/) |
| [password guessing on one account](../rules/local/brute_force_burst.yaml) | Medium | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) |
| [powerShell opens a password window](../rules/local/password_window_loaded.yaml) | Medium | [T1056.002](https://attack.mitre.org/techniques/T1056/002/) |
| [powerShell session opened from another computer](../rules/local/remote_powershell.yaml) | Medium | [T1021.006](https://attack.mitre.org/techniques/T1021/006/) |
| [powerShell with a hidden (encoded) command](../rules/local/encoded_powershell.yaml) | Medium | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) [T1027.010](https://attack.mitre.org/techniques/T1027/010/) |
| [program started at each sign-in (Run key)](../rules/local/run_key.yaml) | Medium | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) |
| [program started through WMI](../rules/local/remote_wmi_command.yaml) | Medium | [T1047](https://attack.mitre.org/techniques/T1047/) |
| [scheduled task that runs a script](../rules/local/scheduled_task_script.yaml) | Medium | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) |
| [scheduled task written with a command](../rules/local/scheduled_task_changed.yaml) | Medium | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) |
| [script asks for the user's password](../rules/local/fake_password_prompt.yaml) | Medium | [T1056.002](https://attack.mitre.org/techniques/T1056/002/) |
| [service ticket requested with weak encryption](../rules/local/kerberoasting.yaml) | Medium | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) |
| [several discovery commands in a row](../rules/local/discovery_commands_burst.yaml) | Medium | [T1033](https://attack.mitre.org/techniques/T1033/) [T1082](https://attack.mitre.org/techniques/T1082/) [T1016](https://attack.mitre.org/techniques/T1016/) |
| [unusual program opens the password vault](../rules/local/password_library_loaded.yaml) | Medium | [T1555.004](https://attack.mitre.org/techniques/T1555/004/) |
