"""Attacks that other people did on real Microsoft tenants, and published as logs.

Source: https://github.com/splunk/attack_data (Apache 2.0). Nothing is kept in this repository: the files are downloaded when the test runs.
"""
from __future__ import annotations

import json
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from .lab import Result, detect, prepare, spread
from .tables import from_azure

COMMIT = "5950536c6392deaf5332da997ce41c48f4ac4e05"
BASE = f"https://media.githubusercontent.com/media/splunk/attack_data/{COMMIT}/datasets/attack_techniques/"
# file -> title, rules of which at least one must react
RECORDINGS = {
    "T1078.004/azure_automation_runbook/azure-activity.log": ("Runbook created in Azure Automation", "automation_created"),
    "T1078.004/azure_runbook_webhook/azure-activity.log": ("Web address that starts a runbook", "automation_created"),
    "T1136.003/azure_automation_account/azure-activity.log": ("Automation account created", "automation_created"),
    "T1078/azure_ad_multiple_appids_and_useragents_auth/azure_ad_multiple_appids_and_useragents_auth.log": ("Search for an application without MFA", "mfa_gap_scan"),
    "T1087.004/azurehound/azurehound.log": ("Directory read with AzureHound", "directory_read_in_bulk"),
    "T1098.001/azure_ad_federated_identity_credential/azure-audit.log": ("External identity added to an application", "app_secret_added"),
    "T1098.001/azure_ad_service_principal_credentials/azure-audit.log": ("Secret added to an application", "app_secret_added"),
    "T1098.003/azure_ad_admin_consent/azure_ad_admin_consent.log": ("Consent given for the whole company", "app_consent"),
    "T1098.003/azure_ad_assign_global_administrator/azure-audit.log": ("Global administrator role given", "admin_role_given"),
    "T1098.003/azure_ad_assign_privileged_role/azure-audit.log": ("Powerful role given", "admin_role_given"),
    "T1098.003/azure_ad_bypass_admin_consent/azure_ad_bypass_admin_consent.log": ("Permission taken without consent", "app_powerful_permission"),
    "T1098.003/azure_ad_pim_role_activated/azure-audit.log": ("Powerful role activated (PIM)", "admin_role_given"),
    "T1098.003/azure_ad_privileged_graph_perm_assigned/azure_ad_privileged_graph_perm_assigned.log": ("Powerful permission requested by an application", "app_permission_requested"),
    "T1098.003/azure_ad_privileged_role_serviceprincipal/azure-audit.log": ("Powerful role given to an application", "admin_role_given"),
    "T1098.003/azure_ad_spn_privesc/azure_ad_spn_privesc.log": ("Application that raises its own rights", "app_powerful_permission admin_role_given"),
    "T1098.005/azure_ad_register_new_mfa_method/azure_ad_register_new_mfa_method.log": ("New MFA method", "mfa_method_added"),
    "T1098.005/azure_ad_suspicious_device_registration/azure_ad_suspicious_device_registration.log": ("Many devices registered", "many_devices_joined"),
    "T1098/azure_ad_add_serviceprincipal_owner/azure-audit.log": ("Owner added to an application", "app_owner_added"),
    "T1098/azure_ad_enable_and_reset/azure-audit.log": ("Old account opened again", "account_reopened"),
    "T1098/azure_ad_guest_user_type_changed_to_member/azure-audit.log": ("Guest changed into a member", "account_link_changed"),
    "T1098/azure_ad_set_immutableid/azure-audit.log": ("Hidden identifier changed", "account_link_changed"),
    "T1110.001/azure_ad_high_number_of_failed_authentications_for_user/azuread.log": ("Password guessing", "password_guessing"),
    "T1110.001/azure_ad_successful_authentication_from_different_ips/azuread.log": ("One account, several addresses", "impossible_travel new_country"),
    "T1110.003/azure_ad_distributed_spray/azure_ad_distributed_spray.log": ("Password spray from many addresses", "password_spray_many_addresses password_spray"),
    "T1110.003/password_spraying_azuread/azuread_signin.log": ("Password spray from one address", "password_spray"),
    "T1136.003/azure_ad_external_guest_user_invited/azure-audit.log": ("Outsider invited", "guest_invited"),
    "T1136.003/azure_ad_multiple_service_principals_created/azure_ad_multiple_service_principals_created.log": ("Many applications created", "many_apps_created"),
    "T1185/azure_ad_concurrent_sessions_from_different_ips/azuread.log": ("Session used from two places", "impossible_travel"),
    "T1484.002/new_federated_domain/azure-audit.log": ("New federated domain", "federation_changed"),
    "T1528/azure_ad_user_consent_blocked/azure_ad_user_consent_blocked.log": ("Risky application blocked by Microsoft", "app_consent"),
    "T1528/azure_ad_user_consent_declined/azure_ad_user_consent_declined.log": ("Risky application refused by the user", "app_consent_refused"),
    "T1528/azure_ad_user_consent_granted/azure_ad_user_consent_granted.log": ("Risky application accepted by the user", "app_consent"),
    "T1528/device_code_authentication/azure-audit.log": ("Sign-in with a device code", "device_code_sign_in"),
    "T1556.006/azure_ad_new_mfa_method_registered_for_user/azuread.log": ("New MFA method for another user", "mfa_method_added"),
    "T1556.006/azure_ad_temporary_access_pass/azure-audit.log": ("Temporary access pass created", "mfa_method_added"),
    "T1556/azuread/azure-audit.log": ("MFA switched off", "mfa_removed"),
    "T1562/azuread_disable_blockconsent_for_riskapps/azuread_disable_blockconsent_for_riskapps.log": ("Protection against risky applications switched off", "protection_weakened"),
    "T1621/azure_ad_multiple_denied_mfa_requests/azure_ad_multiple_denied_mfa_requests.log": ("Many MFA requests refused", "mfa_fatigue"),
    "T1621/multiple_failed_mfa_requests/azure-audit.log": ("Many MFA requests without answer", "mfa_fatigue"),
    "T1114.003/o365_email_forwarding_rule_created/o365_email_forwarding_rule_created.log": ("Emails forwarded by a mailbox rule", "hidden_mail_rule"),
    "T1114.003/o365_mailbox_forwarding_enabled/o365_mailbox_forwarding_enabled.json": ("Mailbox forwarded", "mail_forwarded_outside"),
    "T1114/o365_new_forwarding_mailflow_rule_created/o365_new_forwarding_mailflow_rule_created.log": ("Emails of the company forwarded", "mail_forwarded_outside"),
    "T1564.008/o365/o365_suspicious_mailbox_rule.log": ("Mailbox rule that hides emails", "hidden_mail_rule"),
    "T1098.002/o365_mailbox_folder_read_granted/o365_mailbox_folder_read_granted.log": ("Folder of a mailbox opened to others", "mailbox_opened_to_others"),
    "T1114.002/o365_inbox_shared_with_all_users/o365_inbox_shared_with_all_users.log": ("Inbox opened to everybody", "mailbox_opened_to_others"),
}


def read(raw: bytes) -> list[dict]:
    """JSON lines, a JSON list, or objects one after the other."""
    text, decoder, i, out = raw.decode("utf-8-sig", "replace"), json.JSONDecoder(), 0, []
    while i < len(text):
        if text[i] in " \r\n\t,":
            i += 1
            continue
        try:
            value, i = decoder.raw_decode(text, i)
            out += value if isinstance(value, list) else [value]
        except ValueError:
            end = text.find("\n", i)
            i = len(text) if end < 0 else end + 1
    return [o for o in out if isinstance(o, dict)]


def download(path: str) -> bytes:
    for attempt in range(4):
        try:
            with urllib.request.urlopen(BASE + path, timeout=60) as answer:                                            # noqa: S310 (fixed address)
                return answer.read()
        except OSError:
            if attempt == 3:
                raise
            time.sleep(2 * attempt + 1)
    raise AssertionError


def run(engine, rules) -> list[Result]:
    with ThreadPoolExecutor(6) as pool:
        files = dict(zip(RECORDINGS, pool.map(download, RECORDINGS), strict=True))
    out = []
    for path, (title, wanted) in RECORDINGS.items():
        rows = [r for r in map(from_azure, read(files[path])) if r and r[1]["TimeGenerated"]]
        prepare(engine)
        engine.load(rows)
        tables = {t for t, _ in rows}
        result = Result(path, title, wanted.split())
        if rows:
            result.alerts = detect(engine, [r for r in rules if tables & set(r.tables)], *spread(rows))
        out.append(result)
    return out
