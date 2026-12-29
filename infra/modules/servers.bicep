// What the agent takes from the Windows servers of the company, connected with Azure Arc.
// Only the events that the rules read: each GB costs money.

param name string
param location string
param workspaceId string
param tags object

resource windows 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {
  name: 'dcr-${name}-windows'
  location: location
  tags: tags
  kind: 'Windows'
  properties: {
    description: 'Security, Sysmon, PowerShell and System events for the rules of Cloud-SOC'
    dataSources: {
      windowsEventLogs: [
        {
          name: 'events'
          streams: ['Microsoft-Event']
          xPathQueries: loadJsonContent('../events.json')
        }
      ]
    }
    destinations: {
      logAnalytics: [
        {
          name: 'sentinel'
          workspaceResourceId: workspaceId
        }
      ]
    }
    dataFlows: [
      {
        streams: ['Microsoft-Event']
        destinations: ['sentinel']
      }
    ]
  }
}

output ruleId string = windows.id
