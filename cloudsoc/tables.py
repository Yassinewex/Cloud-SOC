"""The tables of Microsoft Sentinel that the rules read, and the way real Azure logs arrive in them."""
from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from xml.sax.saxutils import escape

# Same names and types as in a Log Analytics workspace, only the columns that are useful here
TABLES = {
    "SigninLogs": "TimeGenerated:datetime, Id:string, UserPrincipalName:string, UserDisplayName:string, UserId:string, AppDisplayName:string, AppId:string, "
                  "IPAddress:string, Location:string, LocationDetails:dynamic, ClientAppUsed:string, UserAgent:string, DeviceDetail:dynamic, ResultType:string, "
                  "ResultDescription:string, AuthenticationProtocol:string, AuthenticationRequirement:string, ConditionalAccessStatus:string, "
                  "ResourceDisplayName:string, CorrelationId:string, SessionId:string, UserType:string",
    "AuditLogs": "TimeGenerated:datetime, Id:string, OperationName:string, Category:string, Result:string, ResultReason:string, LoggedByService:string, "
                 "InitiatedBy:dynamic, TargetResources:dynamic, AdditionalDetails:dynamic, CorrelationId:string",
    "AzureActivity": "TimeGenerated:datetime, OperationNameValue:string, ActivityStatusValue:string, CategoryValue:string, Caller:string, CallerIpAddress:string, "
                     "ResourceProviderValue:string, ResourceGroup:string, SubscriptionId:string, _ResourceId:string, Properties:string, Authorization:string, "
                     "CorrelationId:string",
    "AZKVAuditLogs": "TimeGenerated:datetime, OperationName:string, ResultType:string, ResultSignature:string, HttpStatusCode:int, CallerIpAddress:string, "
                     "Identity:dynamic, Id:string, ClientInfo:string, _ResourceId:string",
    "StorageBlobLogs": "TimeGenerated:datetime, AccountName:string, OperationName:string, AuthenticationType:string, StatusCode:string, StatusText:string, "
                       "CallerIpAddress:string, UserAgentHeader:string, Uri:string, ObjectKey:string, ResponseBodySize:long, RequesterUpn:string, _ResourceId:string",
    "MicrosoftGraphActivityLogs": "TimeGenerated:datetime, RequestUri:string, RequestMethod:string, ResponseStatusCode:int, UserId:string, ServicePrincipalId:string, "
                                  "AppId:string, IPAddress:string, UserAgent:string, SignInActivityId:string",
    "OfficeActivity": "TimeGenerated:datetime, OfficeWorkload:string, Operation:string, UserId:string, ClientIP:string, ResultStatus:string, "
                      "OfficeObjectId:string, Parameters:string, Item:string",
    "Event": "TimeGenerated:datetime, Computer:string, EventLog:string, Source:string, EventID:int, EventData:string",
}
COLUMNS = {t: dict(c.split(":") for c in text.split(", ")) for t, text in TABLES.items()}


def when(value: str) -> str:
    """Azure writes its dates in several ways. Returns one that every tool reads."""
    if m := re.fullmatch(r"(\d+)/(\d+)/(\d{4}) (\d+):(\d\d):(\d\d) ([AP])M", value):
        month, day, year, hour, minute, second = map(int, m.groups()[:6])
        return datetime(year, month, day, hour % 12 + 12 * (m[7] == "P"), minute, second, tzinfo=UTC).isoformat()
    return value


def _name(value) -> str:
    return value.get("value", "") if isinstance(value, dict) else value or ""


def _signin(r: dict, p: dict) -> dict:
    place = p.get("location") or {}
    return {
        "Id": p.get("id"), "UserPrincipalName": p.get("userPrincipalName"), "UserDisplayName": p.get("userDisplayName"), "UserId": p.get("userId"),
        "AppDisplayName": p.get("appDisplayName"), "AppId": p.get("appId"), "IPAddress": p.get("ipAddress") or r.get("callerIpAddress"),
        "Location": place.get("countryOrRegion") or r.get("location"), "LocationDetails": place, "ClientAppUsed": p.get("clientAppUsed"),
        "UserAgent": p.get("userAgent"), "DeviceDetail": p.get("deviceDetail"), "ResultType": str(r.get("resultType")), "ResultDescription": r.get("resultDescription"),
        "AuthenticationProtocol": p.get("authenticationProtocol"), "AuthenticationRequirement": p.get("authenticationRequirement"),
        "ConditionalAccessStatus": p.get("conditionalAccessStatus"), "ResourceDisplayName": p.get("resourceDisplayName"), "CorrelationId": p.get("correlationId"),
        "SessionId": p.get("sessionId"), "UserType": p.get("userType")}


def _audit(r: dict, p: dict) -> dict:
    return {
        "Id": p.get("id"), "OperationName": r.get("operationName"), "Category": p.get("category"), "Result": p.get("result"), "ResultReason": p.get("resultReason"),
        "LoggedByService": p.get("loggedByService"), "InitiatedBy": p.get("initiatedBy"), "TargetResources": p.get("targetResources"),
        "AdditionalDetails": p.get("additionalDetails"), "CorrelationId": p.get("correlationId")}


def _activity(r: dict, p: dict) -> dict:
    http = r.get("httpRequest") or {}
    return {
        "OperationNameValue": _name(r.get("operationName")).upper(), "ActivityStatusValue": _name(r.get("status")), "CategoryValue": _name(r.get("eventSource")),
        "Caller": r.get("caller"), "CallerIpAddress": http.get("clientIpAddress") or (r.get("claims") or {}).get("ipaddr"),
        "ResourceProviderValue": _name(r.get("resourceProviderName")).upper(), "ResourceGroup": r.get("resourceGroupName"), "SubscriptionId": r.get("subscriptionId"),
        "_ResourceId": (r.get("resourceUri") or r.get("resourceId") or "").lower(), "Properties": json.dumps(p),
        "Authorization": json.dumps(r.get("authorization")), "CorrelationId": r.get("correlationId")}


def _graph(p: dict) -> dict:
    return {
        "RequestUri": p.get("requestUri"), "RequestMethod": p.get("requestMethod"), "ResponseStatusCode": p.get("responseStatusCode"), "UserId": p.get("userId"),
        "ServicePrincipalId": p.get("servicePrincipalId"), "AppId": p.get("appId"), "IPAddress": p.get("ipAddress"), "UserAgent": p.get("userAgent"),
        "SignInActivityId": p.get("signInActivityId")}


def _office(r: dict) -> dict:
    values = r.get("Parameters")
    return {
        "TimeGenerated": r.get("CreationTime"), "OfficeWorkload": r.get("Workload"), "Operation": r.get("Operation"), "UserId": r.get("UserId"),
        "ClientIP": r.get("ClientIP"), "ResultStatus": r.get("ResultStatus"), "OfficeObjectId": r.get("ObjectId"),
        "Item": json.dumps(r["Item"]) if isinstance(r.get("Item"), dict) else r.get("Item"),
        "Parameters": values if isinstance(values, str) else json.dumps(values or [])}


def from_azure(record: dict) -> tuple[str, dict] | None:
    """One log line exported by Azure -> its table and its columns. None if no rule reads this kind of log."""
    record = record.get("body") or record
    p, kind = record.get("properties") or {}, record.get("category")
    if "Workload" in record and "Operation" in record:
        table, row = "OfficeActivity", _office(record)
    elif kind == "SignInLogs":
        table, row = "SigninLogs", _signin(record, p)
    elif kind == "AuditLogs":
        table, row = "AuditLogs", _audit(record, p)
    elif kind == "MicrosoftGraphActivityLogs":
        table, row = "MicrosoftGraphActivityLogs", _graph(p)
    elif "eventTimestamp" in record and "operationName" in record:
        table, row = "AzureActivity", _activity(record, p)
    else:
        return None
    row.setdefault("TimeGenerated", record.get("time") or record.get("eventTimestamp"))
    row["TimeGenerated"] = when(row["TimeGenerated"])
    return table, {k: v for k, v in row.items() if v is not None}


def from_windows(event: dict) -> tuple[str, dict]:
    """One Windows event, as Detection-Lab saves them -> the table Event, as the Azure agent writes it."""
    known = {"Channel", "Provider_Name", "EventID", "TimeCreated", "Computer"}
    inside = "".join(f'<Data Name="{k}">{escape(str(v))}</Data>' for k, v in event.items() if k not in known and v is not None)
    return "Event", {
        "TimeGenerated": event["TimeCreated"], "Computer": event["Computer"], "EventLog": event["Channel"], "Source": event["Provider_Name"], "EventID": int(event["EventID"]),
        "EventData": f'<DataItem type="System.XmlData"><EventData xmlns="http://schemas.microsoft.com/win/2004/08/events/event">{inside}</EventData></DataItem>'}
