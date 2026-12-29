# Put it in your Azure

> These templates are compiled and checked at each change, with the compiler and the security rules of Microsoft. They have **not** been run on a real subscription yet: read each step, and use a test subscription first.

## What you need

- An Azure subscription where you are **Owner**. For the sign-ins, also the role **Security Administrator** in Entra ID.
- The [Azure command line](https://learn.microsoft.com/cli/azure/install-azure-cli), then `az login`.
- **Entra ID P1 or P2** to send the sign-ins. Without it, the audit log and everything about Azure still work.

## What it costs

| Part | Price |
|---|---|
| Microsoft Sentinel, first 31 days | Free up to 10 GB a day |
| Azure activity, Microsoft 365 activity | Free, always |
| Sign-ins, vault, storage and Windows events | Paid by GB, after the 31 days |

Three protections are already in the templates: a limit of 1 GB a day, an email when the month passes half of the budget, and only the Windows events that a rule reads.

## 1. The place for the logs

Write your email address in [`infra/main.bicepparam`](../infra/main.bicepparam), then look at what will be created before you create it:

```
az deployment sub what-if --location westeurope --template-file infra/main.bicep --parameters infra/main.bicepparam
az deployment sub create --name cloudsoc --location westeurope --template-file infra/main.bicep --parameters infra/main.bicepparam
```

| Created | Why |
|---|---|
| Workspace with Microsoft Sentinel | Keeps the logs 90 days. Cannot be deleted by mistake, and records who reads it |
| Activity log of the subscription | Who created, changed or deleted what |
| Storage and Key Vault | Two protected examples, with their logs: no public access, no shared key, deleted data can come back |
| Collection rule for Windows servers | The list of events that the agent sends |
| Phishing list | From Phishing-Analyzer |
| Budget | Warns by email |

## 2. The other logs

- **Entra ID:** set `connectEntra = true` and deploy again. If a new month has started since the first deployment, also write the first date of the budget, for example `param budgetStart = '2027-01-01'`.
- **Microsoft 365:** in Microsoft Sentinel, open **Content hub**, install **Microsoft 365**, open its connector and tick **Exchange**.
- **A Windows server of the company:** connect it with [Azure Arc](https://learn.microsoft.com/azure/azure-arc/servers/learn/quick-enable-hybrid-vm), install [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon), then:

```
az connectedmachine extension create --machine-name SERVER --resource-group GROUP --location westeurope --name AzureMonitorWindowsAgent --publisher Microsoft.Azure.Monitor --type AzureMonitorWindowsAgent
az monitor data-collection rule association create --name cloudsoc --resource SERVER_ID --rule-id RULE_ID
```

`RULE_ID` is the output `serverRuleId` of the deployment. [`Enable-Telemetry.ps1`](https://github.com/Yassinewex/Detection-Lab/blob/main/lab/Enable-Telemetry.ps1) shows which Windows logs must be on. The [Active Directory lab](https://github.com/Yassinewex/Active-Directory-IIS-Lab) gives you a server to try with.

## 3. The rules

Azure refuses a rule when the table that it reads does not exist yet. So wait until the first logs arrive (about 30 minutes), then add the groups you have:

```
param ruleGroups = ['azure', 'data', 'identity', 'mail', 'linked', 'local']
```

| Group | Needs |
|---|---|
| `azure` | Nothing more |
| `data` | One read of the vault and one of the storage, so that their tables exist |
| `identity` | Entra ID with P1 or P2 |
| `mail` | Microsoft 365 |
| `local` | A Windows server |
| `linked` | Entra ID and a Windows server |

Deploy again with the same command. Then watch the alerts for some days, and add your own exceptions before you trust them.

## 4. Send the incidents to the SOC

Create an API token in the [SOC platform](https://github.com/Yassinewex/SOC), put it in the `SOC_TOKEN` variable, then:

```
python -m cloudsoc sync --subscription SUBSCRIPTION_ID --soc http://127.0.0.1:5000
```

Each incident is sent once, even if you run the command every five minutes.

## 5. When an account is stolen

```
python -m cloudsoc contain name@company.com --keep emergency@company.com
```

It says what it would do. With `--apply`, it blocks the account and closes its sessions. An account given with `--keep` is never blocked: always keep one emergency account that no script can touch.

## Remove everything

```
az lock delete --name keep-the-logs --resource-group rg-cloudsoc --resource log-cloudsoc --resource-type Microsoft.OperationalInsights/workspaces
az group delete --name rg-cloudsoc
az monitor diagnostic-settings subscription delete --name to-cloudsoc
az consumption budget delete --budget-name budget-cloudsoc
```

If you connected Entra ID, also delete `to-cloudsoc` in **Entra ID → Diagnostic settings**. The vault keeps its name for 90 days after it is deleted: to start again before that, change `name` in the parameters.
