/**
 * Room "azure-security", signature exercise (room review wave 2): "Who can reach
 * what? Role assignments at every scope." The learner reads an `az role assignment
 * list --include-inherited` export for two managed identities plus the AzureActivity
 * rows behind them, finds the inherited assignment that lets the web app's identity
 * list storage keys, the identity that keeps writing the RDP rule back, and writes
 * the containment request without breaking the app.
 *
 * The room-review proposal grades this with KQL on a mission dataset (AzureActivity
 * plus a role-assignment table); that needs a new entry in the shared dataset
 * registry, so this version reads the exports.
 */
import type { MissionTask } from "../types";

const SUB = "/subscriptions/8f3a9c2e-4b1d-4e7a-9c6f-1a2b3c4d5e6f";

const ROLES = [
  "$ az role assignment list --assignee b2c3d4e5-f6a7-4b8c-9d0e-1f2a3b4c5d6e --all --include-inherited -o table",
  "# principal: nexacorp-webapp (system-assigned managed identity of the public web app)",
  "Principal                             Role                           Scope",
  "------------------------------------  -----------------------------  ------------------------------------------------------------------------------------------------",
  `b2c3d4e5-f6a7-4b8c-9d0e-1f2a3b4c5d6e  Key Vault Secrets User         ${SUB}/resourceGroups/nexacorp-prod-rg/providers/Microsoft.KeyVault/vaults/nexacorp-prod-kv`,
  `b2c3d4e5-f6a7-4b8c-9d0e-1f2a3b4c5d6e  Monitoring Metrics Publisher   ${SUB}/resourceGroups/nexacorp-prod-rg/providers/Microsoft.Insights/components/nexacorp-webapp-ai`,
  `b2c3d4e5-f6a7-4b8c-9d0e-1f2a3b4c5d6e  Contributor                    ${SUB}/resourceGroups/nexacorp-prod-rg`,
  `b2c3d4e5-f6a7-4b8c-9d0e-1f2a3b4c5d6e  Reader                         ${SUB}`,
  "",
  "$ az role assignment list --assignee 4e5f6a7b-8c9d-4e0f-a1b2-c3d4e5f6a7b8 --all --include-inherited -o table",
  "# principal: aa-nexacorp-ops (system-assigned managed identity of the Automation account)",
  "Principal                             Role                           Scope",
  "------------------------------------  -----------------------------  ------------------------------------------------------------------------------------------------",
  `4e5f6a7b-8c9d-4e0f-a1b2-c3d4e5f6a7b8  Network Contributor            ${SUB}/resourceGroups/nexacorp-net-rg`,
  `4e5f6a7b-8c9d-4e0f-a1b2-c3d4e5f6a7b8  Reader                         ${SUB}`,
  "",
  "# Platform baseline (wiki): every managed identity gets Reader at the subscription through the",
  "# 'mi-baseline-reader' policy. Workload roles are granted on the resource, never on a resource group.",
].join("\n");

const ACTIVITY = [
  "AzureActivity",
  "| where TimeGenerated between (datetime(2026-06-13) .. datetime(2026-06-15T03:00:00Z))",
  "| where OperationNameValue has_any ('roleAssignments', 'listKeys', 'securityRules', 'jobSchedules', 'runbooks')",
  "| project TimeGenerated, Caller, CallerIpAddress, OperationNameValue, ActivityStatusValue, _ResourceId, Properties",
  "",
  "TimeGenerated              Caller                                CallerIpAddress  OperationNameValue                                               ActivityStatusValue  _ResourceId (short)",
  "2026-06-13T22:40:17Z       c7d8e9f0-1a2b-4c3d-8e4f-5a6b7c8d9e0f  203.0.113.44     MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE                    Success              resourceGroups/nexacorp-prod-rg/providers/Microsoft.Authorization/roleAssignments/9a1e...",
  "    Properties.requestbody: {\"Properties\":{\"RoleDefinitionId\":\".../roleDefinitions/b24988ac-6180-42a0-ab88-20f7382dd24c\",\"PrincipalId\":\"b2c3d4e5-f6a7-4b8c-9d0e-1f2a3b4c5d6e\",\"PrincipalType\":\"ServicePrincipal\",\"Scope\":\"" + SUB + "/resourceGroups/nexacorp-prod-rg\"}}",
  "2026-06-13T22:48:02Z       c7d8e9f0-1a2b-4c3d-8e4f-5a6b7c8d9e0f  203.0.113.44     MICROSOFT.AUTOMATION/AUTOMATIONACCOUNTS/RUNBOOKS/WRITE           Success              resourceGroups/nexacorp-ops-rg/providers/Microsoft.Automation/automationAccounts/aa-nexacorp-ops/runbooks/net-health",
  "2026-06-13T22:52:40Z       c7d8e9f0-1a2b-4c3d-8e4f-5a6b7c8d9e0f  203.0.113.44     MICROSOFT.AUTOMATION/AUTOMATIONACCOUNTS/JOBSCHEDULES/WRITE       Success              .../automationAccounts/aa-nexacorp-ops/jobSchedules/5d0c... (runbook net-health, schedule hourly-health)",
  "2026-06-14T09:12:55Z       priya.raman@nexacorp.example          10.20.0.15       MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE                    Success              resourceGroups/nexacorp-prod-rg/providers/Microsoft.KeyVault/vaults/nexacorp-prod-kv/providers/Microsoft.Authorization/roleAssignments/77b2...  (CHG0041802: Key Vault Secrets User for the new reporting job)",
  "2026-06-15T01:00:09Z       4e5f6a7b-8c9d-4e0f-a1b2-c3d4e5f6a7b8  198.51.100.120     MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/WRITE      Success              resourceGroups/nexacorp-net-rg/providers/Microsoft.Network/networkSecurityGroups/nsg-web-tier/securityRules/allow-mgmt-3389",
  "2026-06-15T01:47:30Z       soc.oncall@nexacorp.example           10.20.0.31       MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/DELETE     Success              .../networkSecurityGroups/nsg-web-tier/securityRules/allow-mgmt-3389",
  "2026-06-15T02:00:11Z       4e5f6a7b-8c9d-4e0f-a1b2-c3d4e5f6a7b8  198.51.100.120     MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/WRITE      Success              .../networkSecurityGroups/nsg-web-tier/securityRules/allow-mgmt-3389",
  "2026-06-15T02:09:48Z       b2c3d4e5-f6a7-4b8c-9d0e-1f2a3b4c5d6e  203.0.113.44     MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION                Success              resourceGroups/nexacorp-prod-rg/providers/Microsoft.Storage/storageAccounts/nexacorpproddata",
  "",
  "Directory lookup: c7d8e9f0-1a2b-4c3d-8e4f-5a6b7c8d9e0f = app registration svc-deploy-sp (CI pipeline; its builds run from 10.20.8.0/24).",
  "198.51.100.120 is an Azure Automation service address for the region.",
].join("\n");

export const AZURE_ROLE_SCOPE: MissionTask = {
  type: "mission",
  id: "azure-scope",
  heading: "Who Can Reach What? Role Assignments at Every Scope",
  mentor: "Linnea Achebe, Azure Security Engineer",
  story: "Linnea has the Key Vault alert open from earlier and two more facts: at 02:09 the web app's identity listed the keys of the production storage account, and the RDP rule the on-call deleted at 01:47 was back at 02:00. \"Its only role is Secrets User on the vault. That's what the app team says. Pull every assignment it actually has, at every scope, and tell me where the extra reach came from and what keeps writing that rule.\"",
  objective: "Find the inherited assignment that grants the extra reach, who created it, and the identity behind the returning rule; then write the containment request.",
  artifacts: [
    { id: "roles", title: "Role assignments, both managed identities (--include-inherited)", format: "mono", body: ROLES },
    { id: "activity", title: "AzureActivity, 13 to 15 June", format: "mono", body: ACTIVITY },
  ],
  steps: [
    {
      kind: "fields", id: "reach", xp: 40,
      prompt: "1. In the role export for **nexacorp-webapp**, compare each assignment with the platform baseline.\n2. Name the **role** that lets it list the storage account keys, and the **scope** where that role was granted.\n3. In AzureActivity, find the **roleAssignments/write** that created it and name the **caller** (the app registration).",
      artifactIds: ["roles", "activity"],
      fields: [
        {
          id: "role", label: "Role that grants listKeys on the storage account", format: "text", accept: ["re:^contributor$"],
          coach: "listKeys is a control-plane action. Which of the four roles includes control-plane actions on a storage account?",
          traps: [
            { value: "Key Vault Secrets User", say: "Secrets User is a data-plane role scoped to the vault: it reads secrets in nexacorp-prod-kv and nothing on a storage account." },
            { value: "Reader", say: "Reader is the platform baseline at the subscription and has no actions that change or reveal anything: listKeys is a POST action Reader does not have." },
          ],
        },
        {
          id: "scope", label: "Scope of that assignment", format: "text",
          accept: ["re:^(/subscriptions/8f3a9c2e-4b1d-4e7a-9c6f-1a2b3c4d5e6f/resourcegroups/)?nexacorp-prod-rg/?$"],
          coach: "The scope column: a resource group, so the role is inherited by everything inside it, the storage account included.",
          traps: [
            { value: SUB, say: "That is the Reader baseline's scope. The role you named sits one level down." },
          ],
        },
        {
          id: "caller", label: "Caller that created the assignment", format: "text",
          accept: ["svc-deploy-sp", "c7d8e9f0-1a2b-4c3d-8e4f-5a6b7c8d9e0f"],
          coach: "Two roleAssignments/write rows. One is on the vault, under a change number, from the office network.",
          traps: [
            { value: "priya.raman@nexacorp.example", say: "Priya's assignment is on the vault, under CHG0041802, for the reporting job, from an internal address. The one on nexacorp-prod-rg came from 203.0.113.44, not the pipeline's 10.20.8.0/24." },
          ],
        },
      ],
      hint: "The baseline says workload roles live on resources. One assignment of the web app's identity is on a resource group instead.",
      where: "The Scope column in the first export, then the roleAssignments/write rows: the PrincipalId and Scope in Properties.requestbody tie a row to an assignment.",
      worked: "**Contributor** at **nexacorp-prod-rg**, inherited by nexacorp-proddata and everything else in the group. Created at 22:40:17 on 13 June by **svc-deploy-sp** (c7d8e9f0-...) from 203.0.113.44, the same address that read the vault secret, not the pipeline's 10.20.8.0/24.",
      debrief: "Azure RBAC is additive and inherits downward: an identity has the union of every role at every scope above the resource. That is why the app team's answer (\"its role is on the vault\") was true and incomplete. --include-inherited, or the resource's Access control page, is the only honest view of what an identity can reach.",
      solution: { values: { role: "Contributor", scope: `${SUB}/resourceGroups/nexacorp-prod-rg`, caller: "svc-deploy-sp" } },
    },
    {
      kind: "fields", id: "persist", xp: 25,
      prompt: "1. Find who wrote the RDP rule back at **02:00**.\n2. Name that identity, and the **schedule** that runs it.",
      artifactIds: ["roles", "activity"],
      fields: [
        {
          id: "writer", label: "Identity writing the rule back (name)", format: "text", accept: ["aa-nexacorp-ops"],
          coach: "Match the Caller GUID on the securityRules/write rows to a principal in the second export.",
          traps: [
            { value: "svc-deploy-sp", say: "svc-deploy-sp set this up on 13 June, but the 01:00 and 02:00 writes come from another principal, from an Azure Automation address. Deleting the rule again will not hold while that one runs." },
          ],
        },
        {
          id: "schedule", label: "Schedule that runs it", format: "text", accept: ["hourly-health"],
          coach: "The jobSchedules/write row links a runbook to a schedule.",
        },
      ],
      hint: "Two writes, an hour apart, from the same GUID and an Automation service address.",
      where: "The securityRules/write rows at 01:00 and 02:00, the second role export, and the jobSchedules/write row on 13 June.",
      worked: "The caller 4e5f6a7b-... is **aa-nexacorp-ops**, the Automation account's identity, with Network Contributor on nexacorp-net-rg. Its runbook net-health runs on schedule **hourly-health**, both created by svc-deploy-sp on 13 June.",
      debrief: "A managed identity is not the attacker; it is the attacker's code running with the platform's credentials. That is persistence through Automation, and it outlives a password reset on svc-deploy-sp.",
    },
    {
      kind: "report", id: "contain", xp: 45,
      prompt: "Write the containment request for the cloud platform team. One slot per action.",
      slots: [
        {
          id: "remove", label: "1. Assignment to remove", maxWords: 40, placeholder: "Role, principal, scope",
          checks: [
            { label: "The Contributor assignment", anyOf: ["contributor"] },
            { label: "On the resource group", anyOf: ["nexacorp-prod-rg", "resource group"] },
          ],
          forbidden: [
            { pattern: "re:\\b(remove|delete|revoke)\\b[^.]{0,40}\\bsecrets user\\b", say: "Key Vault Secrets User is the app's intended role; removing it takes the production site down. Rotate the secret it exposed instead." },
          ],
        },
        {
          id: "persistence", label: "2. Stop the rule coming back", maxWords: 40, placeholder: "What to disable, then the rule",
          checks: [
            { label: "Disables the schedule or runbook", anyOf: ["hourly-health", "net-health", "runbook", "schedule"] },
            { label: "Then removes the RDP rule", anyOf: ["allow-mgmt-3389", "rdp rule", "3389"] },
          ],
        },
        {
          id: "identity", label: "3. The app registration", maxWords: 30, placeholder: "What happens to its credentials",
          checks: [
            { label: "Names svc-deploy-sp", anyOf: ["svc-deploy-sp", "c7d8e9f0"] },
            { label: "Removes or rotates its secrets or certificates", anyOf: ["rotate", "remove", "revoke", "disable", "reset"] },
          ],
        },
        {
          id: "rotate", label: "4. What was exposed and must be rotated", maxWords: 40, placeholder: "Keys and secrets",
          checks: [
            { label: "The storage account keys", anyOf: ["storage", "nexacorpproddata", "account key"] },
            { label: "The SQL connection string secret", anyOf: ["sql", "connection string"] },
          ],
        },
      ],
      solution: {
        slots: {
          remove: "Remove Contributor for nexacorp-webapp's identity at nexacorp-prod-rg. Keep Key Vault Secrets User on the vault.",
          persistence: "Disable schedule hourly-health and the net-health runbook in aa-nexacorp-ops, then delete allow-mgmt-3389.",
          identity: "Remove svc-deploy-sp's client secrets and certificates and review its other assignments.",
          rotate: "Regenerate both keys of nexacorpproddata and rotate the sql-connection-string secret.",
        },
      },
      hint: "Order matters: stop what recreates the problem before you remove the problem.",
      where: "Everything comes from your two earlier answers and the Key Vault alert the room opened with.",
      worked: "Remove Contributor at nexacorp-prod-rg (keep Secrets User); disable hourly-health and net-health, then delete allow-mgmt-3389; remove svc-deploy-sp's credentials; regenerate nexacorpproddata keys and rotate sql-connection-string.",
      debrief: "Containment in Azure is an RBAC edit as much as a credential reset. The request names each assignment by role, principal and scope, so the platform team removes exactly that one, and the app keeps running.",
    },
  ],
};
