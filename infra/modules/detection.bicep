// Rules, list of phishing sites, and what happens when an incident is created

param workspaceName string
param ruleGroups array

var rules = filter(loadJsonContent('../rules.json'), rule => contains(ruleGroups, rule.group))
var linked = filter(rules, rule => rule.group == 'linked')

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

resource phishing 'Microsoft.SecurityInsights/watchlists@2024-03-01' = {
  scope: workspace
  name: 'PhishingIndicators'
  properties: {
    displayName: 'Phishing indicators'
    description: 'Sites, files and senders found by Phishing-Analyzer'
    provider: 'Phishing-Analyzer'
    source: 'phishing.csv'
    itemsSearchKey: 'Value'
    contentType: 'text/csv'
    numberOfLinesToSkip: 0
    rawContent: loadTextContent('../phishing.csv')
  }
}

@batchSize(5)
resource analytics 'Microsoft.SecurityInsights/alertRules@2024-03-01' = [
  for rule in rules: {
    scope: workspace
    name: rule.id
    kind: 'Scheduled'
    properties: rule.properties
    dependsOn: [phishing]
  }
]

// An alert that links a computer of the company and the cloud is read first
resource first 'Microsoft.SecurityInsights/automationRules@2024-03-01' = if (!empty(linked)) {
  scope: workspace
  name: guid(workspace.id, 'read-first')
  properties: {
    displayName: 'Read first: an attack that goes from a computer to the cloud'
    order: 1
    triggeringLogic: {
      isEnabled: true
      triggersOn: 'Incidents'
      triggersWhen: 'Created'
      conditions: [
        {
          conditionType: 'Property'
          conditionProperties: {
            propertyName: 'IncidentRelatedAnalyticRuleIds'
            operator: 'Contains'
            propertyValues: [
              for rule in linked: extensionResourceId(workspace.id, 'Microsoft.SecurityInsights/alertRules', rule.id)
            ]
          }
        }
      ]
    }
    actions: [
      {
        order: 1
        actionType: 'ModifyProperties'
        actionConfiguration: {
          severity: 'High'
          status: 'Active'
          labels: [
            { labelName: 'local-and-cloud' }
          ]
        }
      }
    ]
  }
  dependsOn: [analytics]
}

output rulesInstalled int = length(rules)
