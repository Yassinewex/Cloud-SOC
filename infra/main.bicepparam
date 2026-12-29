using 'main.bicep'

param name = 'cloudsoc'
param retentionDays = 90
param dailyCapGb = 1
param monthlyBudget = 20
param contactEmail = 'you@example.com'

// First deployment: leave these two lines like this. Then follow docs/deploy.md
param connectEntra = false
param ruleGroups = []
