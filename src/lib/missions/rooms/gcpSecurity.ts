/**
 * Room "gcp-security" (NexaCorp, nexacorp-prod): the signature exercise.
 *
 *   gcp-mx1  follow the principal chain through impersonation in Cloud Audit Logs: the human at
 *            the root, each service account the attacker became, the first external address and
 *            the bindings that let each hop happen                                  (fields)
 */
import type { MissionTask } from "../types";

const SA = (n: string) => `${n}@nexacorp-prod.iam.gserviceaccount.com`;

const E1 = {
  "timestamp": "2026-05-19T01:15:22.418Z",
  "gcp.audit.log_type": "ADMIN_ACTIVITY",
  "gcp.audit.service_name": "run.googleapis.com",
  "gcp.audit.method_name": "google.cloud.run.v2.Services.UpdateService",
  "gcp.audit.resource_name": "projects/nexacorp-prod/locations/europe-west1/services/web-frontend",
  "gcp.audit.authentication_info.principal_email": SA("svc-cicd"),
  "gcp.audit.request_metadata.caller_ip": "10.128.0.14",
  "gcp.audit.request_metadata.caller_supplied_user_agent": "Terraform/1.8.5 terraform-provider-google/5.30.0",
  "gcp.audit.authorization_info": [{ "permission": "iam.serviceAccounts.actAs", "resource": `projects/-/serviceAccounts/${SA("web-frontend")}`, "granted": true }],
  "gcp.audit.request.service.template.service_account": SA("web-frontend"),
  "gcp.audit.status.code": 0,
};

const E2 = {
  "timestamp": "2026-05-19T02:39:05.902Z",
  "gcp.audit.log_type": "DATA_ACCESS",
  "gcp.audit.service_name": "iamcredentials.googleapis.com",
  "gcp.audit.method_name": "GenerateAccessToken",
  "gcp.audit.resource_name": `projects/-/serviceAccounts/${SA("web-frontend")}`,
  "gcp.audit.authentication_info.principal_email": "m.reyes@nexacorp.example",
  "gcp.audit.request_metadata.caller_ip": "203.0.113.47",
  "gcp.audit.request_metadata.caller_supplied_user_agent": "google-cloud-sdk gcloud/471.0.0 command/gcloud.auth.print-access-token",
  "gcp.audit.authorization_info": [{ "permission": "iam.serviceAccounts.getAccessToken", "resource": `projects/-/serviceAccounts/${SA("web-frontend")}`, "granted": true }],
  "gcp.audit.request.lifetime": "3600s",
  "gcp.audit.status.code": 0,
};

const E3 = {
  "timestamp": "2026-05-19T02:41:00.115Z",
  "gcp.audit.log_type": "ADMIN_ACTIVITY",
  "gcp.audit.service_name": "iam.googleapis.com",
  "gcp.audit.method_name": "google.iam.admin.v1.CreateServiceAccountKey",
  "gcp.audit.resource_name": "projects/-/serviceAccounts/104857392016482750113",
  "gcp.audit.authentication_info.principal_email": SA("web-frontend"),
  "gcp.audit.authentication_info.service_account_delegation_info": [{ "first_party_principal": { "principal_email": "m.reyes@nexacorp.example" } }],
  "gcp.audit.request_metadata.caller_ip": "203.0.113.47",
  "gcp.audit.request_metadata.caller_supplied_user_agent": "google-api-python-client/2.86.0",
  "gcp.audit.authorization_info": [{ "permission": "iam.serviceAccountKeys.create", "resource": `projects/-/serviceAccounts/${SA("svc-data")}`, "granted": true }],
  "gcp.audit.request.name": `projects/-/serviceAccounts/${SA("svc-data")}`,
  "gcp.audit.response.key_type": "USER_MANAGED",
  "gcp.audit.status.code": 0,
};

const E4 = {
  "timestamp": "2026-05-19T02:47:11.000Z",
  "gcp.audit.log_type": "ADMIN_ACTIVITY",
  "gcp.audit.service_name": "cloudresourcemanager.googleapis.com",
  "gcp.audit.method_name": "SetIamPolicy",
  "gcp.audit.resource_name": "projects/nexacorp-prod",
  "gcp.audit.authentication_info.principal_email": SA("svc-data"),
  "gcp.audit.authentication_info.service_account_key_name": `//iam.googleapis.com/projects/nexacorp-prod/serviceAccounts/${SA("svc-data")}/keys/bd73ffdacf96caac9700a969c52195bb1dec8180`,
  "gcp.audit.request_metadata.caller_ip": "203.0.113.47",
  "gcp.audit.request_metadata.caller_supplied_user_agent": "google-api-python-client/2.86.0",
  "gcp.audit.service_data.policy_delta.binding_deltas": [{ "action": "ADD", "role": "roles/owner", "member": `serviceAccount:${SA("svc-data")}` }],
  "gcp.audit.status.code": 0,
};

const KEY_BINDINGS = [
  "roles/iam.serviceAccountTokenCreator for m.reyes on web-frontend",
  "roles/iam.serviceAccountKeyAdmin for web-frontend on svc-data",
  "roles/iam.serviceAccountUser for svc-cicd on web-frontend",
  "roles/resourcemanager.projectIamAdmin for svc-data on the project",
];

export const GCP_CHAIN: MissionTask = {
  type: "mission",
  id: "gcp-mx1",
  heading: "Follow the Principal Chain Through Impersonation",
  mentor: "Rashid Lundqvist, GCP Security Engineer",
  story: "svc-data made itself Owner at 02:47, and web-frontend minted the key it used. Rashid wants the chain before anyone disables an account: \"If we only kill svc-data, whoever sits behind web-frontend just mints another key. Find the start of the chain.\" He exported four Cloud Audit Log entries for nexacorp-prod (Data Access logging is on for the IAM Credentials API) and the IAM policies set on the two service accounts.",
  objective: "Name the identity at the root of the chain, each service account it became, the first outside address, and the binding behind each hop.",
  artifacts: [
    {
      id: "audit", title: "Cloud Audit Logs, nexacorp-prod, 19 May (UTC), four entries", format: "mono",
      body: [E1, E2, E3, E4].map(e => JSON.stringify(e, null, 1)).join("\n\n"),
    },
    {
      id: "sapolicy", title: "gcloud iam service-accounts get-iam-policy, the two accounts", format: "mono",
      body: [
        `# ${SA("web-frontend")}`,
        "bindings:",
        "- members:",
        "  - user:m.reyes@nexacorp.example",
        "  role: roles/iam.serviceAccountTokenCreator",
        "- members:",
        `  - serviceAccount:${SA("svc-cicd")}`,
        "  role: roles/iam.serviceAccountUser",
        "",
        `# ${SA("svc-data")}`,
        "bindings:",
        "- members:",
        `  - serviceAccount:${SA("web-frontend")}`,
        "  role: roles/iam.serviceAccountKeyAdmin",
        "- members:",
        `  - serviceAccount:${SA("svc-etl-runner")}`,
        "  role: roles/iam.serviceAccountUser",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "chain", xp: 50,
      prompt: "1. In every entry, read principal_email, then service_account_delegation_info if it is there: the delegation list names who sat behind a service account.\n2. Walk the chain from svc-data's 02:47 change back to its root.\n3. Find the first address outside Google Cloud in the chain.\n4. In the IAM policies, find the binding that allowed each hop.",
      artifactIds: ["audit", "sapolicy"],
      fields: [
        {
          id: "root", label: "Identity at the root of the chain", format: "text", placeholder: "an account",
          accept: ["m.reyes@nexacorp.example", "re:^\\s*(user:)?m\\.reyes(@nexacorp\\.example)?\\s*$"],
          coach: "Start at 02:41. The principal is a service account, but the delegation list says which identity was acting through it.",
          traps: [
            { value: SA("web-frontend"), say: "web-frontend is the first account in the chain that is not a person. Its 02:41 entry carries service_account_delegation_info: someone acted through it." },
            { value: SA("svc-cicd"), say: "svc-cicd deployed web-frontend at 01:15 from the CI runner with Terraform. That is the normal release path, and it runs web-frontend as the same account as always." },
          ],
        },
        {
          id: "hop1", label: "First service account the root became", format: "choice",
          options: ["svc-cicd", "web-frontend", "svc-data"], accept: ["web-frontend"],
          coach: "GenerateAccessToken names, in resource_name, the account whose token was issued.",
          traps: [{ value: "svc-cicd", say: "svc-cicd only used actAs to deploy, an hour before the attack, from 10.128.0.14 inside the VPC. The attacker never touched it." }],
        },
        {
          id: "hop2", label: "How svc-data acted at 02:47", format: "choice",
          options: [
            "Its own user-managed key, created at 02:41",
            "A token issued to m.reyes through impersonation",
            "web-frontend's token, under svc-data's name",
          ],
          accept: ["Its own user-managed key, created at 02:41"],
          coach: "Compare the authentication fields of the 02:47 entry with those of 02:41.",
          traps: [
            { value: "A token issued to m.reyes through impersonation", say: "The 02:47 entry has no service_account_delegation_info. It has service_account_key_name, and that key ID is the one created at 02:41." },
            { value: "web-frontend's token, under svc-data's name", say: "A token works only as the account it was issued for. The 02:47 call authenticated with svc-data's key, named in service_account_key_name." },
          ],
        },
        {
          id: "ip", label: "First outside address in the chain", format: "ip", placeholder: "IPv4",
          accept: ["203.0.113.47"],
          coach: "Read caller_ip on the earliest entry in the chain, not on the deploy.",
          traps: [{ value: "10.128.0.14", say: "10.128.0.14 is a private address inside the VPC: the CI runner's 01:15 deploy, which is not part of the chain." }],
        },
        {
          id: "bindkey", label: "Binding that let the chain reach svc-data", format: "choice",
          options: KEY_BINDINGS, accept: [KEY_BINDINGS[1]],
          coach: "The 02:41 call needed iam.serviceAccountKeys.create on svc-data. Find which role on svc-data grants it, and to whom.",
          traps: [
            { value: KEY_BINDINGS[0], say: "That binding let m.reyes get web-frontend's token at 02:39: the first hop. Reaching svc-data took a second binding, on svc-data itself." },
            { value: KEY_BINDINGS[3], say: "projectIamAdmin let svc-data change the project policy at 02:47. It does not let anyone create svc-data's keys." },
          ],
        },
        {
          id: "bindroot", label: "Binding that let the root become web-frontend", format: "choice",
          options: KEY_BINDINGS, accept: [KEY_BINDINGS[0]],
          coach: "GenerateAccessToken checks iam.serviceAccounts.getAccessToken on the target account.",
          traps: [{ value: KEY_BINDINGS[2], say: "Service Account User grants actAs, for deploying code that runs as the account. svc-cicd used it at 01:15. GenerateAccessToken needs Token Creator." }],
        },
      ],
      hint: "Read the entries in time order and note, for each one, who is the principal and who is in the delegation list.",
      where: "The delegation list is in the 02:41 entry; the key name is in the 02:47 entry; the roles are in the second artifact.",
      worked: "Root: m.reyes@nexacorp.example. At 02:39 m.reyes, from 203.0.113.47, asked iamcredentials for a web-frontend token; Token Creator on web-frontend allowed it. At 02:41 web-frontend, with m.reyes in service_account_delegation_info, created a user-managed key for svc-data; Service Account Key Admin on svc-data allowed it. At 02:47 svc-data, signed in with that key, added itself as Owner. The 01:15 svc-cicd deploy is the normal Terraform release from inside the VPC.",
      debrief: "In GCP, the principal on an entry is the last identity in the chain, not the first. service_account_delegation_info is how you get from the service account back to the person, and service_account_key_name is how you tie a call to a key minted earlier. Containment follows the chain from the root: revoke m.reyes's sessions and reset the credentials, remove the Token Creator and Key Admin bindings, delete the minted key, then remove svc-data's Owner and leftover grants. Disabling svc-data alone leaves the root able to mint again.",
    },
  ],
};
