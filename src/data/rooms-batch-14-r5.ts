import type { TelemetryEvent } from "@/lib/sim/types";

// ── Event 0b (log_analysis): unauthorized service-account KEY minted ──────────
const createSaKeyEvent: TelemetryEvent = {
  id: "evt-gcp-createsakey-001",
  ts: "2026-05-19T02:41:00.000Z",
  source: "cloud_gcp",
  vendor: "GCP Cloud Audit Logs",
  event_type: "cloud_api_call",
  severity: "critical",
  user_email: "web-frontend@nexacorp-prod.iam.gserviceaccount.com",
  src_ip: "203.0.113.47",
  geo: { country: "Netherlands", city: "Amsterdam" },
  description: "Cloud Audit Logs entry for a CreateServiceAccountKey call in nexacorp-prod",
  mitre_technique: "T1098.001",
  mitre_tactic: "Persistence",
  raw: {
    "gcp.audit.method_name": "google.iam.admin.v1.CreateServiceAccountKey",
    "gcp.audit.service_name": "iam.googleapis.com",
    "gcp.audit.resource_name": "projects/-/serviceAccounts/104857392016482750113",
    "gcp.audit.authentication_info.principal_email": "web-frontend@nexacorp-prod.iam.gserviceaccount.com",
    "gcp.audit.request_metadata.caller_ip": "203.0.113.47",
    "gcp.audit.request_metadata.caller_supplied_user_agent": "google-api-python-client/2.86.0",
    "gcp.audit.status.code": 0,
    "gcp.audit.status.message": "",
    "gcp.audit.request.name": "projects/-/serviceAccounts/svc-data@nexacorp-prod.iam.gserviceaccount.com",
    "gcp.audit.request.private_key_type": "TYPE_GOOGLE_CREDENTIALS_FILE",
    "gcp.audit.request.key_algorithm": "KEY_ALG_RSA_2048",
    "gcp.audit.response.name": "projects/nexacorp-prod/serviceAccounts/svc-data@nexacorp-prod.iam.gserviceaccount.com/keys/bd73ffdacf96caac9700a969c52195bb1dec8180",
    "gcp.audit.response.key_id": "bd73ffdacf96caac9700a969c52195bb1dec8180",
    "gcp.audit.response.key_type": "USER_MANAGED",
    "gcp.audit.log_type": "ADMIN_ACTIVITY",
    "gcp.audit.severity": "NOTICE",
    "cloud.account.id": "nexacorp-prod",
    "action_result": "allowed",
  },
};

// ── Event 1 (log_analysis): IAM privilege escalation via SetIamPolicy ─────────
const setIamPolicyEvent: TelemetryEvent = {
  id: "evt-gcp-setiampolicy-001",
  ts: "2026-05-19T02:47:11.000Z",
  source: "cloud_gcp",
  vendor: "GCP Cloud Audit Logs",
  event_type: "cloud_role_change",
  severity: "critical",
  user_email: "svc-data@nexacorp-prod.iam.gserviceaccount.com",
  src_ip: "203.0.113.47",
  geo: { country: "Netherlands", city: "Amsterdam" },
  description: "Cloud Audit Logs entry for a SetIamPolicy call on the nexacorp-prod project",
  mitre_technique: "T1098.003",
  mitre_tactic: "Privilege Escalation",
  raw: {
    "gcp.audit.method_name": "SetIamPolicy",
    "gcp.audit.service_name": "cloudresourcemanager.googleapis.com",
    "gcp.audit.resource_name": "projects/nexacorp-prod",
    "gcp.audit.authentication_info.principal_email": "svc-data@nexacorp-prod.iam.gserviceaccount.com",
    "gcp.audit.request_metadata.caller_ip": "203.0.113.47",
    "gcp.audit.request_metadata.caller_supplied_user_agent": "google-api-python-client/2.86.0",
    "gcp.audit.status.code": 0,
    "gcp.audit.status.message": "",
    "gcp.audit.request.policy.bindings": [
      {
        "role": "roles/bigquery.dataViewer",
        "members": ["serviceAccount:svc-data@nexacorp-prod.iam.gserviceaccount.com"],
      },
      {
        "role": "roles/editor",
        "members": ["serviceAccount:svc-data@nexacorp-prod.iam.gserviceaccount.com"],
      },
      {
        "role": "roles/owner",
        "members": ["serviceAccount:svc-data@nexacorp-prod.iam.gserviceaccount.com"],
      },
      {
        "role": "roles/resourcemanager.projectIamAdmin",
        "members": ["serviceAccount:svc-data@nexacorp-prod.iam.gserviceaccount.com"],
      },
    ],
    "gcp.audit.response.bindings": [
      {
        "role": "roles/bigquery.dataViewer",
        "members": ["serviceAccount:svc-data@nexacorp-prod.iam.gserviceaccount.com"],
      },
      {
        "role": "roles/editor",
        "members": ["serviceAccount:svc-data@nexacorp-prod.iam.gserviceaccount.com"],
      },
      {
        "role": "roles/owner",
        "members": ["serviceAccount:svc-data@nexacorp-prod.iam.gserviceaccount.com"],
      },
      {
        "role": "roles/resourcemanager.projectIamAdmin",
        "members": ["serviceAccount:svc-data@nexacorp-prod.iam.gserviceaccount.com"],
      },
    ],
    "gcp.project.id": "nexacorp-prod",
    "gcp.resource.type": "project",
    "gcp.audit.log_type": "ADMIN_ACTIVITY",
    "gcp.audit.severity": "NOTICE",
    "action_result": "allowed",
  },
};

// ── Event 2 (log_analysis): public Cloud Storage bucket exfil ─────────────────
const publicBucketExfilEvent: TelemetryEvent = {
  id: "evt-gcp-storage-exfil-001",
  ts: "2026-05-19T03:05:44.000Z",
  source: "cloud_gcp",
  vendor: "GCP Cloud Storage usage logs",
  event_type: "cloud_storage_access",
  severity: "critical",
  src_ip: "198.51.100.66",
  geo: { country: "Russia", city: "Moscow" },
  description: "Cloud Storage usage log record for an object read from a nexacorp-prod bucket",
  mitre_technique: "T1530",
  mitre_tactic: "Collection",
  raw: {
    "gcp.storage.usage.time_micros": 1779159944000000,
    "gcp.storage.usage.c_ip": "198.51.100.66",
    "gcp.storage.usage.c_ip_type": 1,
    "gcp.storage.usage.c_ip_region": "",
    "gcp.storage.usage.cs_method": "GET",
    "gcp.storage.usage.cs_uri": "/nexacorp-customer-exports/exports/customers_full_2026Q2.csv",
    "gcp.storage.usage.sc_status": 200,
    "gcp.storage.usage.cs_bytes": 0,
    "gcp.storage.usage.sc_bytes": 48302911,
    "gcp.storage.usage.time_taken_micros": 8412000,
    "gcp.storage.usage.cs_host": "storage.googleapis.com",
    "gcp.storage.usage.cs_referer": "",
    "gcp.storage.usage.cs_user_agent": "python-requests/2.31.0",
    "gcp.storage.usage.s_request_id": "ADPycdtq3Rk9wLzX2mVb7nE4sHf8uJ1oQ6aYcG5iTp0rKe",
    "gcp.storage.usage.cs_operation": "GET_Object",
    "gcp.storage.usage.cs_bucket": "nexacorp-customer-exports",
    "gcp.storage.usage.cs_object": "exports/customers_full_2026Q2.csv",
    "gcp.project.id": "nexacorp-prod",
  },
};

// ── Event 3 (analyst_choice): benign vs malicious service-account activity ────
const benignServiceAccountEvent: TelemetryEvent = {
  id: "evt-gcp-sa-benign-001",
  ts: "2026-05-19T09:00:12.000Z",
  source: "cloud_gcp",
  vendor: "GCP Cloud Audit Logs",
  event_type: "cloud_api_call",
  severity: "low",
  user_email: "svc-cicd@nexacorp-prod.iam.gserviceaccount.com",
  src_ip: "10.128.0.14",
  hostname: "gke-nexacorp-prod-pool-1-a3f9",
  description: "The svc-cicd service account listed Compute Engine instances in the nexacorp-prod project",
  raw: {
    "gcp.audit.method_name": "v1.compute.instances.list",
    "gcp.audit.service_name": "compute.googleapis.com",
    "gcp.audit.resource_name": "projects/nexacorp-prod",
    "gcp.audit.authentication_info.principal_email": "svc-cicd@nexacorp-prod.iam.gserviceaccount.com",
    "gcp.audit.request_metadata.caller_ip": "10.128.0.14",
    "gcp.audit.request_metadata.caller_supplied_user_agent": "google-cloud-sdk gcloud/462.0.1",
    "gcp.audit.status.code": 0,
    "gcp.audit.status.message": "",
    "gcp.audit.log_type": "DATA_ACCESS",
    "gcp.audit.severity": "INFO",
    "gcp.project.id": "nexacorp-prod",
    "action_result": "allowed",
  },
};

// ── Event 4 (flag task): service-account key theft + metadata server abuse ────
// eslint-disable-next-line @typescript-eslint/no-unused-vars -- authored attack-event, not yet wired into a room task
const metadataKeyTheftEvent: TelemetryEvent = {
  id: "evt-gcp-metadata-theft-001",
  ts: "2026-05-19T02:42:30.000Z",
  source: "cloud_gcp",
  vendor: "GCP Cloud Audit Logs",
  event_type: "cloud_api_call",
  severity: "critical",
  user_email: "svc-data@nexacorp-prod.iam.gserviceaccount.com",
  src_ip: "203.0.113.47",
  geo: { country: "Netherlands", city: "Amsterdam" },
  description: "Cloud Audit Logs entry for a CreateServiceAccountKey call in nexacorp-prod",
  mitre_technique: "T1552.005",
  mitre_tactic: "Credential Access",
  raw: {
    "gcp.audit.method_name": "google.iam.admin.v1.CreateServiceAccountKey",
    "gcp.audit.service_name": "iam.googleapis.com",
    "gcp.audit.resource_name": "projects/-/serviceAccounts/104857392016482750113",
    "gcp.audit.authentication_info.principal_email": "web-frontend@nexacorp-prod.iam.gserviceaccount.com",
    "gcp.audit.request_metadata.caller_ip": "203.0.113.47",
    "gcp.audit.request_metadata.caller_supplied_user_agent": "google-api-python-client/2.86.0",
    "gcp.audit.status.code": 0,
    "gcp.audit.status.message": "",
    "gcp.audit.response.key_id": "bd73ffdacf96caac9700a969c52195bb1dec8180",
    "gcp.audit.response.key_type": "USER_MANAGED",
    "gcp.audit.log_type": "ADMIN_ACTIVITY",
    "gcp.audit.severity": "NOTICE",
    "gcp.project.id": "nexacorp-prod",
    "action_result": "allowed",
  },
};

const gcpRoom = {
  id: "gcp-security",
  title: "Google Cloud Platform (GCP) Security Essentials",
  description:
    "Learn how to investigate Google Cloud Platform environments as a SOC analyst. Cover GCP's core building blocks (projects, resources, Cloud IAM, service accounts), the essential services (Compute Engine, Cloud Storage, VPC), how Cloud Audit Logs record every action across Admin Activity and Data Access logs, Security Command Center as GCP's built-in threat detector, and the most common real-world GCP attacks: over-privileged service accounts, stolen service-account keys, public Cloud Storage buckets, IAM privilege escalation via SetIamPolicy, metadata-server credential theft, and crypto-mining on Compute Engine. Throughout, GCP concepts are contrasted with their closest AWS equivalents to build on knowledge you may already have.",
  difficulty: "intermediate" as const,
  category: "Cloud Security",
  estimatedMinutes: 84,
  xp: 385,
  icon: "🌐",
  prerequisites: ["cloud-security-monitoring"],
  tasks: [
    // ── Reading 1: GCP basics + AWS contrast ────────────────────────────────
    {
      type: "reading" as const,
      id: "gcp-r1",
      heading: "What Is GCP, and How Does It Map to What You Already Know?",
      content:
        `**Google Cloud Platform (GCP)** is Google's cloud computing platform: the third major public cloud provider alongside AWS (Amazon Web Services) and Microsoft Azure. Like the others, GCP lets an organization rent computing power, storage, and networking from Google's data centers instead of owning physical servers. If you already understand AWS or Azure security, GCP will feel very familiar in concept, even though almost every name is different.\n\n` +
        `**The GCP Resource Hierarchy**\n\n` +
        `Everything in GCP lives inside a **project**: a container that holds resources (virtual machines, storage buckets, databases, networks) and is the basic unit of billing, permissions, and isolation. A **project** in GCP is the rough equivalent of an **AWS account**: it is the boundary a SOC analyst usually investigates within. Projects can be grouped under **folders**, and folders roll up under a single **organization** (typically tied to a company's domain, like nexacorp.com). This is conceptually similar to AWS Organizations grouping multiple AWS accounts. A **resource** is any object you create inside a project: a virtual machine, a storage bucket, a database instance, a network. Every resource has a unique **resource name** (for example, projects/nexacorp-prod/zones/us-central1-a/instances/web-01) that pinpoints exactly what it is and which project it belongs to. This full resource name is what you will see again and again inside audit logs.\n\n` +
        `**Why the Terminology Difference Matters for a SOC Analyst**\n\n` +
        `Many organizations run workloads across more than one cloud provider, and analysts frequently move between AWS, Azure, and GCP tickets in the same shift. Confusing an AWS "IAM role" (a temporary, assumable identity) with a GCP "service account" (a persistent, non-human identity with its own permanent identity and optional keys) is a common and costly mistake early in a GCP investigation: the two behave differently, and that difference is exactly what several of the attacks later in this room depend on.\n\n` +
        `**GCP's Three Core Services Every Analyst Must Know**\n\n` +
        `- **Compute Engine**: GCP's virtual machine service, the equivalent of AWS EC2. Compute Engine instances ("VMs") run applications exactly like a physical server would.\n\n` +
        `- **Cloud Storage**: GCP's object storage service, the equivalent of AWS S3. Data is organized into **buckets**, which can be configured private or, dangerously, public to the entire internet.\n\n` +
        `- **VPC (Virtual Private Cloud)**: GCP also uses the name VPC for its private, isolated network layer, just like AWS. A GCP VPC has subnets and firewall rules that control which traffic is allowed in and out, similar to AWS Security Groups.\n\n` +
        `Just as with AWS, the SOC analyst's core job in GCP is to read the audit trail of **API calls**, every action taken against a GCP project, from creating a virtual machine to changing a permission to downloading a file, and to recognize what's normal versus what's an attack in progress.`,
      codeExample:
        "GCP <-> AWS TERMINOLOGY CHEAT SHEET\n" +
        "=======================================================\n" +
        "GCP Concept                AWS Equivalent\n" +
        "-------------------------------------------------------\n" +
        "Project                    AWS Account\n" +
        "Organization               AWS Organizations (root)\n" +
        "Compute Engine (VM)        EC2 instance\n" +
        "Cloud Storage bucket       S3 bucket\n" +
        "VPC                        VPC\n" +
        "Cloud IAM                  IAM\n" +
        "Service Account            IAM Role (closest analogy,\n" +
        "                           but persistent, not assumed)\n" +
        "Cloud Audit Logs           CloudTrail\n" +
        "Security Command Center    GuardDuty + Security Hub\n" +
        "VPC Flow Logs              VPC Flow Logs (same name!)\n" +
        "Metadata Server            IMDS (Instance Metadata\n" +
        "  (169.254.169.254)          Service, same IP!)\n" +
        "=======================================================\n\n" +
        "GCP RESOURCE HIERARCHY\n" +
        "=======================================================\n" +
        "  Organization (nexacorp.com)\n" +
        "     |\n" +
        "     +-- Folder (e.g. \"Production\")\n" +
        "            |\n" +
        "            +-- Project (nexacorp-prod)\n" +
        "                   |\n" +
        "                   +-- Resources (VMs, buckets, etc.)\n" +
        "=======================================================",
      checkpoint: {
        question: "According to the reading, what is the closest AWS equivalent to a GCP 'project'?",
        options: [
          "AWS Account",
          "AWS Organizations (root)",
          "IAM Role",
          "EC2 instance",
        ],
        answer: 0,
        explanation: "The reading maps a GCP 'Project' to an 'AWS Account'. It is the boundary a SOC analyst usually investigates within, holding resources, billing, and permissions.",
      },
    },

    // ── Reading 2: Cloud IAM & service accounts ─────────────────────────────
    {
      type: "reading" as const,
      id: "gcp-r2",
      heading: "Cloud IAM and Service Accounts: GCP's Permission Model",
      content:
        `**Cloud IAM** is GCP's system for controlling who can do what, exactly like AWS IAM. But GCP's permission model is built around three layers that are worth understanding precisely, because attackers exploit the gaps between them.\n\n` +
        `**Members, Roles, and Bindings**\n\n` +
        `A **member** (also called a principal) is any identity that can be granted access: a human Google account (like j.smith@nexacorp.com), a **service account**, a Google group, or even the special values allUsers (literally everyone on the internet, authenticated or not) and allAuthenticatedUsers (anyone with any Google account). A **role** is a named collection of **permissions**, for example, roles/storage.objectViewer bundles the permission to read objects in a bucket. GCP has three tiers of roles: **basic roles** (Owner, Editor, Viewer: broad, legacy, and dangerous if overused), **predefined roles** (narrower, service-specific, Google-curated, like roles/storage.objectViewer), and **custom roles** (an organization defines its own exact permission set). A **binding** connects a member to a role on a specific resource. This pairing (member + role + resource) is the fundamental unit you will see inside an IAM policy and inside audit logs, most importantly in the method call SetIamPolicy.\n\n` +
        `**Service Accounts: GCP's Non-Human Identity**\n\n` +
        `A **service account** is a special kind of account intended for applications and virtual machines rather than people. It has its own email-like identity (usually ending in .iam.gserviceaccount.com) and its own set of granted permissions. This is GCP's closest analog to an AWS IAM role, but with one critical difference: a service account is a **persistent identity**, not something temporarily "assumed." A service account can authenticate in two ways: (1) by being **attached to a resource** (like a Compute Engine VM), in which case the VM can request short-lived credentials from the metadata server, similar to how an EC2 instance profile works; or (2) via a **service account key**, a long-lived JSON credential file that can be downloaded and used from absolutely anywhere on the internet, with no expiration unless manually revoked (newer organizations block key creation by default, and an administrator can set an expiry, but many existing projects still allow keys that never expire). This second option is functionally identical in risk to a leaked AWS IAM user access key: if a service account key JSON file is exposed (committed to a public code repository, left in a container image, emailed insecurely), an attacker can use it indefinitely until someone notices and deletes it.\n\n` +
        `**Why Over-Privileged Service Accounts Are GCP's #1 Real-World Risk**\n\n` +
        `In practice, the single most common GCP misconfiguration security teams find is a service account granted the basic **Editor** or even **Owner** role at the project level (far more access than the application actually needs) simply because it was the fastest way to make something work during development, and nobody ever narrowed it down afterward. Because service accounts don't have the same "this is clearly a human, and humans get MFA-prompted" visibility that user accounts do, over-privileged service accounts often go unnoticed for a very long time, making them an extremely attractive target: compromise one, and you may inherit sweeping project-wide permissions with a single stolen credential.`,
      codeExample:
        "IAM POLICY BINDING ANATOMY (simplified JSON)\n" +
        "=======================================================\n" +
        "{\n" +
        "  \"bindings\": [\n" +
        "    {\n" +
        "      \"role\": \"roles/storage.objectViewer\",\n" +
        "      \"members\": [\n" +
        "        \"serviceAccount:svc-data@nexacorp-prod.iam.gserviceaccount.com\"\n" +
        "      ]\n" +
        "    }\n" +
        "  ]\n" +
        "}\n" +
        "  role:    which permission bundle\n" +
        "  members: which identities receive it\n" +
        "=======================================================\n\n" +
        "GCP ROLE TIERS -- LEAST TO MOST DANGEROUS IF MISUSED\n" +
        "=======================================================\n" +
        "Predefined role   roles/storage.objectViewer  (narrow,\n" +
        "                  scoped to one service)\n" +
        "Custom role       org-defined exact permission set\n" +
        "Basic role        roles/editor  (broad, most resources)\n" +
        "Basic role        roles/owner   (full control, incl.\n" +
        "                  IAM itself -- equivalent to AWS\n" +
        "                  AdministratorAccess)\n" +
        "=======================================================\n\n" +
        "SERVICE ACCOUNT AUTHENTICATION -- TWO PATHS\n" +
        "=======================================================\n" +
        "1. Attached to a VM   -> short-lived creds via metadata\n" +
        "                         server (like an EC2 instance\n" +
        "                         profile -- safer)\n" +
        "2. Downloaded JSON key -> long-lived, works from ANYWHERE\n" +
        "                          until manually revoked (like a\n" +
        "                          leaked AWS access key -- risky)\n" +
        "=======================================================",
    },

    // ── Reading 3: Cloud Audit Logs & Security Command Center ───────────────
    {
      type: "reading" as const,
      id: "gcp-r3",
      heading: "Cloud Audit Logs and Security Command Center: GCP's Audit Trail and Threat Detector",
      content:
        `**Cloud Audit Logs** is GCP's audit-logging service: the direct equivalent of AWS CloudTrail. Nearly every action taken in a GCP project, whether through the web Console, the gcloud command-line tool, or an application calling a GCP API directly, generates an entry in Cloud Audit Logs. Just like CloudTrail, each entry answers who did it, what they did, where from, when, and whether it succeeded.\n\n` +
        `**The Four Types of Cloud Audit Logs**\n\n` +
        `GCP splits audit activity into four log types, and knowing which is which is essential for a SOC analyst: **Admin Activity logs** record configuration and metadata changes, creating a VM, changing an IAM policy, creating a service account key. These are ALWAYS enabled and cannot be turned off, similar to AWS management events. **Data Access logs** record who accessed data, reading an object from a Cloud Storage bucket, querying a BigQuery table. Critically, Data Access logs are NOT enabled by default for most services (except for a few, like BigQuery) because of their high volume. This is the exact same visibility gap as AWS S3 data events not being logged by default, and it means a SOC analyst investigating a suspected data download may find no logs at all unless Data Access logging was explicitly turned on in advance. One more blind spot sits on top of that: Cloud Audit Logs never record access to PUBLIC objects (those readable through allUsers or allAuthenticatedUsers), even with Data Access logging on. Anonymous reads are visible only in Cloud Storage usage logs, which must also be enabled per bucket. **System Event logs** record actions GCP itself takes automatically (like automatically restarting a VM after a hardware failure). These are always enabled and rarely security-relevant. **Policy Denied logs** record when a request was blocked by a security policy (like an Organization Policy or VPC Service Controls). These are extremely valuable for spotting an attacker's failed attempts to escalate access or exfiltrate data.\n\n` +
        `**Where Cloud Audit Logs Go**\n\n` +
        `Cloud Audit Log entries are written into **Cloud Logging** (GCP's centralized logging service) and can be routed via a **log sink** to BigQuery, Cloud Storage, or exported to an external SIEM in near-real time. This is exactly analogous to CloudTrail delivering to an S3 bucket and then a SIEM. Every entry's logName ends in the stream it belongs to: cloudaudit.googleapis.com%2Factivity, %2Fdata_access, %2Fsystem_event or %2Fpolicy. Most SIEM exports copy that into a log type field, shown in this room as gcp.audit.log_type (ADMIN_ACTIVITY, DATA_ACCESS, SYSTEM_EVENT, POLICY_DENIED).\n\n` +
        `**Security Command Center (SCC): GCP's Built-In Threat Detector**\n\n` +
        `**Security Command Center** is GCP's managed security and risk platform. Think of it as GCP's combined answer to AWS GuardDuty (automated threat detection) and AWS Security Hub (centralized findings and posture management). SCC continuously analyzes Cloud Audit Logs, VPC Flow Logs, and other signals, and automatically raises findings for things like publicly-exposed Cloud Storage buckets, anomalous IAM grants, leaked service account credentials being used, and cryptocurrency-mining process behavior on a Compute Engine VM. Like GuardDuty, SCC findings arrive pre-scored with a severity and category, making them an excellent starting point for triage, but exactly as with GuardDuty, the underlying Cloud Audit Log entries are still where the deep investigation actually happens.\n\n` +
        `**VPC Flow Logs in GCP**\n\n` +
        `GCP's **VPC Flow Logs** use the identical name to their AWS counterpart and serve the same purpose: capturing connection metadata (source IP, destination IP, ports, protocol, bytes, and whether traffic was allowed or denied) flowing through a VPC, without capturing payload content. This is your network-layer view whenever the audit log alone doesn't tell the full story.`,
      codeExample:
        "THE FOUR TYPES OF CLOUD AUDIT LOGS\n" +
        "=======================================================\n" +
        "Log Type          Enabled By Default?   Example\n" +
        "-------------------------------------------------------\n" +
        "Admin Activity     ALWAYS (cannot        SetIamPolicy,\n" +
        "                   be disabled)          instances.insert\n" +
        "Data Access        NO (must enable,      storage.objects.get,\n" +
        "                   except BigQuery)      bigquery.jobs.query\n" +
        "System Event       ALWAYS                Automatic VM restart\n" +
        "Policy Denied      ALWAYS                Blocked by Org Policy\n" +
        "                                         or VPC Service Ctrl\n" +
        "=======================================================\n\n" +
        "SAMPLE CLOUD AUDIT LOG ENTRY (simplified)\n" +
        "=======================================================\n" +
        "{\n" +
        "  \"gcp.audit.method_name\": \"SetIamPolicy\",\n" +
        "  \"gcp.audit.service_name\":\n" +
        "     \"cloudresourcemanager.googleapis.com\",\n" +
        "  \"gcp.audit.resource_name\": \"projects/nexacorp-prod\",\n" +
        "  \"gcp.audit.authentication_info.principal_email\":\n" +
        "     \"svc-data@nexacorp-prod.iam.gserviceaccount.com\",\n" +
        "  \"gcp.audit.request_metadata.caller_ip\":\n" +
        "     \"203.0.113.47\",\n" +
        "  \"gcp.audit.log_type\": \"ADMIN_ACTIVITY\"\n" +
        "}\n" +
        "=======================================================",
      checkpoint: {
        question: "An attacker holding stolen credentials tries to copy a dataset out of the project, and VPC Service Controls blocks the request. Which Cloud Audit Log type records that blocked attempt?",
        options: [
          "Policy Denied logs",
          "Admin Activity logs",
          "Data Access logs",
          "System Event logs",
        ],
        answer: 0,
        explanation: "Policy Denied logs record requests blocked by a security policy such as an Organization Policy or VPC Service Controls: the reading calls them extremely valuable for spotting an attacker's failed escalation or exfiltration attempts. Admin Activity logs record configuration changes that happened, not a blocked data copy. Data Access logs record reads and writes of data that took place (and are off by default for most services). System Event logs record actions GCP itself takes, such as restarting a VM.",
      },
    },

    // ── Question 1 ────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "gcp-q1",
      question:
        "A file was downloaded from a Cloud Storage bucket last night, but Data Access audit logging was never explicitly enabled for Cloud Storage in this project. What is the most accurate statement about what the SOC will find?",
      options: [
        "Cloud Audit Logs record the storage.objects.get call in full, because Cloud Storage reads sit in the same always-on stream as bucket creation and IAM changes",
        "The storage.objects.get event was very likely not logged, though Admin Activity events like a bucket IAM change still appear, since Data Access logs are off by default",
        "The download is captured only if VPC Flow Logs were enabled on the subnet, since Cloud Storage reads are recorded as network flows rather than audit events",
        "Security Command Center records the download independently of the audit configuration, because Event Threat Detection reads the storage API directly",
      ],
      answer: 1,
      explanation:
        "Data Access logs (which cover read/write operations on the data itself, like storage.objects.get) are NOT enabled by default for most GCP services because of their volume: an administrator must explicitly turn them on. Admin Activity logs (configuration and permission changes, like SetIamPolicy) are ALWAYS enabled and cannot be turned off. This is the exact same visibility gap as AWS S3 data events being off by default, and a SOC analyst should always confirm whether Data Access logging is enabled before assuming the absence of a storage.objects.get event means nobody downloaded anything.",
      xp: 20,
    },

    // ── Reading 4: Common GCP attacks ───────────────────────────────────────
    {
      type: "reading" as const,
      id: "gcp-r4",
      heading: "The Six Attacks Every GCP-Facing SOC Analyst Must Recognize",
      content:
        `Real-world GCP incidents tend to cluster around a small set of repeatable patterns. Knowing these six by name, and by their audit-log signature, lets you triage the majority of GCP alerts quickly.\n\n` +
        `**1. Over-Privileged Service Accounts**: as covered in the IAM reading, a service account holding roles/editor or roles/owner at the project level when it only needs narrow access to one bucket or one API. This isn't an "attack" on its own, but it is the single biggest force-multiplier for every other attack on this list: compromise an over-privileged service account's credentials, and the attacker inherits everything it can do.\n\n` +
        `**2. Service-Account Key Theft**: an attacker creates a new, unauthorized JSON key for an existing service account (google.iam.admin.v1.CreateServiceAccountKey) or steals an already-existing key file from a leaked code repository, a misconfigured container image, or a compromised developer laptop. Because a service account key never expires on its own, this grants indefinite external access: the GCP equivalent of a leaked AWS IAM user access key.\n\n` +
        `**3. Public Cloud Storage Buckets**: a bucket's IAM policy grants roles/storage.objectViewer (or broader) to the special member allUsers or allAuthenticatedUsers, making some or all objects readable by anyone on the internet, no credentials required. Exactly like AWS S3 misconfigurations, this is one of the most common and most damaging real-world cloud data breaches, and because it's a permission on the bucket itself, it can generate no meaningful alert unless the org specifically checks for public bindings (SCC has a dedicated finding, Public bucket ACL, for exactly this).\n\n` +
        `**4. IAM Privilege Escalation via SetIamPolicy**: an identity that has permission to modify a resource's IAM policy (even if it does not itself hold that role) can call SetIamPolicy to grant itself (or any other identity it controls) a far more powerful role, such as roles/owner. This is GCP's direct equivalent of AWS's iam:PutRolePolicy / CreatePolicyVersion privilege-escalation pattern: the attacker never needed "grant myself Owner" permission directly, only the narrower "modify this resource's IAM bindings" permission (resourcemanager.projects.setIamPolicy), which is often overlooked when scoping custom roles.\n\n` +
        `**5. Metadata-Server Credential Theft**: every Compute Engine VM can reach the same special, non-routable address used by AWS EC2, 169.254.169.254, called the **metadata server**. Applications use it to retrieve instance information, including the live, short-lived access token for the VM's attached service account. If an attacker can trigger an unintended outbound request to this address from a vulnerable application (again, most commonly via SSRF, Server-Side Request Forgery), they can steal the service account's active token and use it from anywhere, exactly as with AWS IMDS. GCP's metadata server requires a specific header (Metadata-Flavor: Google) on every request, which raises the bar slightly compared to older AWS IMDSv1, but a vulnerable app that blindly proxies attacker-controlled requests can still be tricked into adding it.\n\n` +
        `**6. Crypto-Mining on Compute Engine**: following any of the credential-theft patterns above, a very common next step is launching a large number of powerful (often GPU-accelerated) Compute Engine VMs, frequently in a region the victim organization doesn't normally use, to run cryptocurrency-mining software at the victim's expense. This maps to Security Command Center's Malware: Cryptomining Bad Domain and Malware: Cryptomining Bad IP findings, raised when a lookup of, or connection to, a domain or IP known for mining is seen, and, just like on AWS, is often first noticed via an unexpected billing spike rather than a security alert.\n\n` +
        `Notice the common thread: attacks 2, 4, 5, and 6 very often chain together in a single incident, a stolen key or stolen metadata-server token (2 or 5) is used to escalate privileges (4), and the newly-gained access is then used to spin up mining infrastructure (6) or exfiltrate data from a bucket (3). This exact chain is what you will investigate in the two log-analysis exercises later in this room.`,
      codeExample:
        "SIX COMMON GCP ATTACKS -- QUICK REFERENCE\n" +
        "=======================================================\n" +
        "1. Over-privileged service account\n" +
        "   -> roles/editor or roles/owner granted too broadly\n" +
        "\n" +
        "2. Service-account key theft\n" +
        "   -> CreateServiceAccountKey (unauthorized) or leaked\n" +
        "      JSON key file -- works forever until revoked\n" +
        "\n" +
        "3. Public Cloud Storage bucket\n" +
        "   -> roles/storage.objectViewer granted to allUsers\n" +
        "\n" +
        "4. IAM privilege escalation via SetIamPolicy\n" +
        "   -> attacker with setIamPolicy permission grants\n" +
        "      themselves roles/owner\n" +
        "\n" +
        "5. Metadata-server credential theft (SSRF)\n" +
        "   -> GET http://169.254.169.254/computeMetadata/v1/\n" +
        "      instance/service-accounts/default/token\n" +
        "      Header: Metadata-Flavor: Google\n" +
        "\n" +
        "6. Crypto-mining on Compute Engine\n" +
        "   -> burst of large/GPU VM instances.insert calls,\n" +
        "      often in an unused region\n" +
        "=======================================================\n\n" +
        "TYPICAL CHAINED ATTACK SEQUENCE\n" +
        "=======================================================\n" +
        "02:41  CreateServiceAccountKey  Unauthorized key minted\n" +
        "02:47  SetIamPolicy             Self-granted roles/owner\n" +
        "03:05  anonymous GET (allUsers) Public-bucket data exfil,\n" +
        "                                usage logs only, no audit entry\n" +
        "03:20+ instances.insert (many)  Crypto-mining VM burst\n" +
        "=======================================================",
    },

    // ── Question 2 ────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "gcp-q2",
      question:
        "A Compute Engine VM has a service account attached to it. A SOC analyst notices that service account's credentials being used to call GCP APIs from a source IP address in Russia, while the VM itself is confirmed still running normally inside GCP in us-central1. What does this most likely indicate?",
      options: [
        "Expected behavior: service account credentials are not bound to a network location, so use from any external IP is by design and needs no follow-up",
        "The VM's short-lived metadata-server token was likely stolen (e.g. via SSRF) and is being replayed by an attacker from outside GCP",
        "Cloud NAT or Private Google Access re-sources the VM's API traffic, so a foreign source IP is normal for a workload running in-region",
        "Workload Identity Federation is mapping an external identity onto the account, a routine configuration that explains the foreign source IP",
      ],
      answer: 1,
      explanation:
        "A short-lived access token retrieved from a VM's metadata server is meant to be used only by that VM, from inside GCP's own network. Seeing the same service account's token used from an unexpected external IP address is the classic signature of metadata-server credential theft (commonly via SSRF), directly analogous to the AWS IMDS credential-theft pattern, and should be treated as a likely active compromise.",
      xp: 25,
    },

    // ── Question 3 ────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "gcp-q3",
      question:
        "An attacker controls a low-privilege service account and wants to end up in full control of the whole project. Which Admin Activity method call would record the step that actually gets them there, and so deserves a critical-severity alert when it involves an unexpected member?",
      options: [
        "storage.buckets.create, creating a new Cloud Storage bucket in the project",
        "SetIamPolicy, replacing or modifying a resource's IAM policy bindings",
        "storage.objects.create, uploading a new object to an existing bucket",
        "cloudresourcemanager.projects.update, changing a project's name or labels",
      ],
      answer: 1,
      explanation:
        "SetIamPolicy changes who can do what on a resource. It is the method behind both legitimate administration AND IAM privilege escalation. When it hands a broad role such as roles/owner or roles/editor to a member that should not hold it, it deserves critical-severity review, exactly like AWS's AttachUserPolicy or PutRolePolicy with an admin policy. The other three are also write calls, but none of them changes anyone's permissions: storage.buckets.create and storage.objects.create add storage resources, and projects.update (the near-miss, because it lives in the same Resource Manager service) only edits project metadata such as the name or labels.",
      xp: 20,
    },

    // ── Matching: GCP service <-> purpose / AWS equivalent ──────────────────
    {
      type: "matching" as const,
      id: "gcp-m1",
      heading: "Match Each GCP Service or Concept to Its Purpose and AWS Equivalent",
      instructions:
        "Match each GCP service or log source on the left to its correct description on the right.",
      pairs: [
        {
          id: "cloudiam",
          left: "Cloud IAM",
          right: "Controls who (members) can do what (roles/permissions) on which resource (bindings); the equivalent of AWS IAM",
        },
        {
          id: "serviceaccount",
          left: "Service Account",
          right: "A persistent, non-human identity used by applications and VMs; can authenticate via an attached resource or a long-lived downloadable JSON key: the closest GCP equivalent to an AWS IAM role",
        },
        {
          id: "computeengine",
          left: "Compute Engine",
          right: "GCP's virtual machine service; each VM can reach the metadata server at 169.254.169.254 to retrieve its service account's live access token: the equivalent of AWS EC2 and IMDS",
        },
        {
          id: "cloudstorage",
          left: "Cloud Storage",
          right: "Object storage organized into buckets; a bucket bound to the allUsers member becomes readable by anyone on the internet: the equivalent of AWS S3",
        },
        {
          id: "cloudauditlogs",
          left: "Cloud Audit Logs",
          right: "Records every API call made in a project across four log types (Admin Activity, Data Access, System Event, Policy Denied): the equivalent of AWS CloudTrail",
        },
        {
          id: "scc",
          left: "Security Command Center",
          right: "Managed threat-detection and posture-management platform that analyzes audit logs and flow logs to raise pre-scored findings: the equivalent of AWS GuardDuty plus Security Hub",
        },
      ],
      explanation:
        "These six building blocks form the backbone of nearly every GCP security investigation, and each has a direct AWS parallel: Cloud IAM defines the permission boundaries (like AWS IAM), service accounts are GCP's persistent non-human identities (closest to AWS IAM roles, though not temporarily assumed), Compute Engine and Cloud Storage are the most commonly attacked resource types (paralleling EC2 and S3), Cloud Audit Logs is the ground-truth audit trail (paralleling CloudTrail), and Security Command Center is the automated first-pass detector (paralleling GuardDuty and Security Hub combined). Recognizing both the GCP name and its closest AWS analog lets an analyst who already knows one cloud provider ramp up quickly on the other.",
      xp: 40,
    },

    // ── Log Analysis 1: SetIamPolicy privilege escalation ───────────────────
    {
      type: "log_analysis" as const,
      id: "gcp-la1",
      heading: "Investigating an IAM Privilege Escalation via SetIamPolicy",
      context:
        "You are a SOC analyst at NexaCorp. Security Command Center raised a finding overnight for an anomalous IAM change in the nexacorp-prod project. The service account in question, svc-data, is normally used only by an internal ETL (data pipeline) job and needs nothing beyond roles/bigquery.dataViewer, though two grants left over from an old migration were never removed: roles/resourcemanager.projectIamAdmin (project IAM admin) and roles/editor. Six minutes earlier, a suspicious CreateServiceAccountKey event had also fired for the same service account (you will examine that event later in this room). SetIamPolicy replaces a project's whole policy, so the request and the response list every binding, old and new. Review the Cloud Audit Log entry below, generated at 02:47 UTC.",
      event: setIamPolicyEvent,
      questions: [
        {
          question:
            "The event shows gcp.audit.method_name 'SetIamPolicy' targeting resource_name 'projects/nexacorp-prod', called by principal_email svc-data@nexacorp-prod.iam.gserviceaccount.com from caller_ip 203.0.113.47 (an external Tor exit node). The response.bindings show the service account now holds roles/owner on top of its leftover grants, including roles/editor. Why is this change especially alarming?",
          options: [
            "roles/editor is the bigger worry, because Editor can rewrite IAM policy while Owner mainly adds billing control",
            "svc-data, meant only for BigQuery reads, granted itself roles/owner: full control, including changing IAM itself",
            "It fits an ETL deploy, since data-pipeline accounts are often given Owner while their jobs are being set up",
            "The impact stays inside BigQuery, because an account's roles only reach the APIs its job normally calls",
          ],
          answer: 1,
          explanation:
            "roles/owner is GCP's most powerful basic role: every permission in the project, including modifying IAM policy itself, deleting resources and managing billing. A service account that should only read BigQuery data now holding roles/owner is a textbook privilege-escalation outcome: the attacker used SetIamPolicy to give themselves, via this account, unrestricted control of nexacorp-prod. The roles/editor binding is a leftover, not part of this call: it appears because the response carries the whole policy. “Editor is the bigger worry” reverses the two roles. Owner is the one that can change IAM; Editor cannot. “It fits an ETL deploy” rationalizes the change; the context says the ETL job needs nothing beyond bigquery.dataViewer (the leftover IAM-admin grant is what made the self-grant possible, not a reason for it), and the call came from a Tor exit node. “The impact stays inside BigQuery” is wrong: a binding on projects/nexacorp-prod applies to every service in the project, whatever the job normally calls.",
          xp: 25,
        },
        {
          question:
            "The caller_ip is 203.0.113.47, a known Tor exit node, and gcp.audit.status.code is 0 with an empty status.message. What does this combination confirm about the outcome of the request?",
          options: [
            "status.code 0 means IAM never evaluated the request, so the escalation is still unconfirmed",
            "status.code 0 with no message means the call succeeded: the escalation took effect",
            "status.code 0 means the request was only queued; success shows up in a later audit entry",
            "It succeeded for the editor binding only; the owner grant would need a second call to apply",
          ],
          answer: 1,
          explanation:
            "In Cloud Audit Logs, status.code 0 (gRPC's OK status) with an empty status.message means the API call succeeded. Combined with the external Tor exit node source IP, this confirms an external attacker executed the privilege-escalation call: a confirmed, active project-wide compromise, not merely an attempt. “IAM never evaluated the request” and “only queued” both invent a non-final meaning for 0; the audit entry records the completed call's result. “Editor binding only” misreads the record: response.bindings (the policy as it stands after the call) lists roles/owner for svc-data alongside roles/editor, so the Owner grant is already in force.",
          xp: 25,
        },
        {
          question:
            "Given this is a confirmed successful privilege escalation to roles/owner from an external Tor IP, what should the analyst's immediate response be?",
          options: [
            "Block 203.0.113.47 at the VPC firewall and close it, since every malicious call so far came from that one IP",
            "Disable svc-data's unauthorized key, strip its elevated bindings, then scope everything done since the key appeared",
            "Delete the svc-data service account at once, which also reverses the changes it made while compromised",
            "Pull svc-data's full audit history first, then remove the bindings once the scope of the attack is clear",
          ],
          answer: 1,
          explanation:
            "A confirmed escalation to project-wide Owner requires containment first: disable the unauthorized service-account key created six minutes earlier and any others from around that time, remove every elevated binding (roles/owner first, then roles/editor and the project-IAM-admin grant, or the account could simply grant itself Owner again), then pull the full audit history for this identity and IP from the key's creation onward to see everything done with that access, and re-scope the account to its original narrow role. “Block the IP … and close” fails twice: a VPC firewall does not govern calls to Google's public APIs, and the attacker can switch exit nodes or use the minted key from anywhere. “Delete the svc-data service account” does not undo anything it already did and destroys the identity you need to investigate. “Pull the full history first” is the right work at the wrong time: the attacker keeps Owner for as long as the scoping takes.",
          xp: 30,
        },
      ],
    },

    // ── Log Analysis 2: public bucket storage.objects.get exfil ─────────────
    {
      type: "log_analysis" as const,
      id: "gcp-la2",
      heading: "Investigating Data Exfiltration from a Public Cloud Storage Bucket",
      context:
        "Continuing the same incident timeline: 18 minutes after the confirmed SetIamPolicy privilege escalation, a request hit the Cloud Storage bucket nexacorp-customer-exports. This bucket was supposed to be reachable only by internal analytics service accounts, but the Admin Activity audit log shows its IAM policy had been altered to grant roles/storage.objectViewer to allUsers. Cloud Audit Logs contain no record of the download itself: the entry below comes from the bucket's Cloud Storage usage logs, which NexaCorp had enabled on this bucket and which are delivered hourly as CSV files to a separate log bucket. Review the event below.",
      event: publicBucketExfilEvent,
      questions: [
        {
          question:
            "The usage-log entry carries no caller identity at all (only an IP (c_ip) and a user agent) and the bucket's IAM policy binds roles/storage.objectViewer to 'allUsers'. What does the member 'allUsers' specifically mean in GCP IAM?",
          options: [
            "Every user in NexaCorp's own Google Workspace domain, and nobody outside the organization",
            "Anyone on the internet, signed in or not. Any anonymous caller with the URL could read it",
            "Any signed-in Google account anywhere, so the caller had to hold some Google identity",
            "Every user and service account that holds at least one IAM role in the nexacorp-prod project",
          ],
          answer: 1,
          explanation:
            "'allUsers' is GCP's special IAM member for everyone on the internet: anonymous, unauthenticated, no Google account required. Binding roles/storage.objectViewer to allUsers makes every object in the bucket readable by anyone who has (or can guess) the URL, the GCP equivalent of an S3 policy granting Principal: '*', and it is why the usage log has no identity to show. “Every user in NexaCorp's Workspace domain” describes a domain: member, not allUsers. “Any signed-in Google account” is the near-miss: that is allAuthenticatedUsers, which still requires a Google identity. “Every member holding a role in the project” describes no special member at all; project role holders are listed individually in the policy.",
          xp: 25,
        },
        {
          question:
            "This download (c_ip 198.51.100.66, Russia, python-requests user agent) appears in the bucket's Cloud Storage usage logs, while Cloud Audit Logs have no DATA_ACCESS entry for it. Why does that matter to the investigation?",
          options: [
            "Usage logs are easier to forge than audit logs, so a finding that rests on a usage log alone should be set aside",
            "Audit logs never record public-object reads; only the usage logs, which are off by default, show this download",
            "The missing DATA_ACCESS entry shows the download never completed, since a successful read is always audited",
            "Data Access logging was off for this bucket; enabling it would have captured this read and the caller's identity",
          ],
          answer: 1,
          explanation:
            "Google documents that Cloud Audit Logs do not track access to public objects. Reads granted through allUsers or allAuthenticatedUsers produce no audit entry at all, whatever the Data Access configuration. To see them you need Cloud Storage usage logs, which are off by default. Here NexaCorp happened to have them enabled, so the analyst can see the download. Otherwise the only trace would be the IAM policy change (an Admin Activity event, always logged), with zero visibility into who read which objects afterward. Turning Data Access logging on would not have helped, and the sc_status 200 with sc_bytes equal to the full file size shows the download completed. Usage logs are written by Google's storage service, not by the caller, so there is no basis for treating them as forgeable, setting them aside would discard the only record of the theft.",
          xp: 25,
        },
        {
          question:
            "Given a 46 MB customer export file was successfully downloaded (sc_status 200, sc_bytes equal to the full object size) by an anonymous internet caller from Russia, what is the correct immediate action?",
          options: [
            "Remove the allUsers binding and close it as remediated, since the public exposure has now been stopped",
            "Remove the allUsers binding, treat it as confirmed customer-data exfiltration, and review all usage-log history",
            "Rename the bucket so its public URL stops resolving, then review who else downloaded the export file",
            "Leave the binding in place until forensics finish, so any further reads can be watched in the usage logs",
          ],
          answer: 1,
          explanation:
            "A read can still be serious data exfiltration when the object holds customer PII, as here. The public binding must come off immediately to stop further exposure; because an anonymous external party completed a download of customer data, this is confirmed exfiltration that triggers incident response and likely breach-notification duties; and the bucket's full usage-log history (audit logs will not show anonymous reads) tells you who else read it while it was public. “Close it as remediated” stops new reads but ignores the data already taken and the other possible readers. “Rename the bucket” is not a fix: the IAM binding, not the name, is what made it public, and the URL change does nothing for the policy. “Leave the binding in place” is right-idea-wrong-time, watching the attacker is not worth exposing more customer data to anyone on the internet.",
          xp: 30,
        },
      ],
    },

    // ── Analyst Choice: benign CI/CD service account activity benign true positive trap ───────
    {
      type: "analyst_choice" as const,
      id: "gcp-ac1",
      heading: "Verdict: Is This Service Account Activity Suspicious?",
      scenario:
        "A SIEM correlation rule flagged an API call made by svc-cicd, the service account NexaCorp's deployment pipeline runs as. The rule fires on any call from a service account with broad compute permissions. The earlier incident has since been contained (IAM bindings rolled back, unauthorized service-account keys revoked). Pipeline documentation: the deployment health check runs daily at 09:00 UTC from the prod GKE (Google Kubernetes Engine) node pool, whose nodes use the 10.128.0.0/20 range, using gcloud. Establish the WHO, WHERE and WHAT from the event below and decide: is it suspicious?",
      event: benignServiceAccountEvent,
      correct_verdict: "benign_true_positive",
      explanation:
        "This is a benign true positive. The rule fired exactly as written: svc-cicd does hold broad compute permissions and really did make this call. What makes it benign is the call itself and where it came from. v1.compute.instances.list is a read-only method that simply enumerates VM instances. It cannot create, modify, or delete anything, and it is one of the most common calls made by deployment tooling, monitoring agents, and CI/CD pipelines to check the current state of infrastructure before or after a deploy. The source IP (10.128.0.14, an internal GKE node private address) and user agent (google-cloud-sdk gcloud/462.0.1) both indicate routine, internal, automated activity, entirely different from the external Tor exit node seen during the actual compromise. gcp.audit.log_type is DATA_ACCESS: read-only configuration calls such as list and get are recorded as Data Access entries (the ADMIN_READ sub-type, enabled in this project), while Admin Activity records only changes, another sign the method carries no write capability. The pipeline documentation (the daily deployment health check from the prod GKE node pool, using gcloud) is the justification you cite when closing it. It is not a false positive, because nothing misfired, and that label would invite switching the rule off. A correlation rule that fires purely on 'this service account has broad permissions' (rather than on the specific action taken and its source) will generate significant noise, so the right refinement is a narrow, owned exclusion for this documented read-only health check, not a weaker rule.",
      fp_trap:
        "It's tempting to escalate this because svc-cicd, like svc-data in the earlier incident, is a service account with elevated compute permissions, and 'broad permissions + recent incident in the project' can feel like enough reason to treat any of its activity as risky. But permission scope alone is not evidence of compromise: the specific method (read-only list, not a write/IAM operation), the source (a trusted internal IP, not external infrastructure), and the context (routine scheduled automation, not an unusual one-off action) all point to benign activity. Escalating every action from every broadly-permissioned service account, regardless of what the action actually does, leads to alert fatigue and pulls attention away from genuinely dangerous write/IAM operations.",
      xp: 30,
    },

    // ── Reading 5: How to investigate GCP audit logs in a SIEM ──────────────
    {
      type: "reading" as const,
      id: "gcp-r5",
      heading: "How to Read and Investigate GCP Audit Log Events in a SIEM",
      content:
        `Once Cloud Audit Logs are forwarded into a SIEM, they typically appear as structured fields prefixed with something like gcp.audit.*: the same fields you have been reviewing throughout this room. A consistent, repeatable workflow turns a wall of JSON into a fast investigation.\n\n` +
        `**Step 1: Establish the WHO**\n\n` +
        `Start with gcp.audit.authentication_info.principal_email. Is this a human Google account (a person: check whether their normal working pattern matches), a service account ending in .iam.gserviceaccount.com (check whether it's meant to run from a specific VM or pipeline only), or another identity entirely? Note that the special members allUsers / allAuthenticatedUsers never appear here as a caller: reads of public objects are not audited at all. Spot them instead in IAM bindings (a SetIamPolicy granting a role to allUsers is an immediate red flag) and in Cloud Storage usage logs, where the anonymous caller shows up only as an IP. The identity tells you what kind of credential compromise, if any, you might be dealing with.\n\n` +
        `**Step 2: Establish the WHERE**\n\n` +
        `Check gcp.audit.request_metadata.caller_ip. Is it an internal GCP range (typically the 10.x private ranges used by Compute Engine or GKE nodes within your VPC), a known corporate office IP, or an unfamiliar external address? Cross-reference against threat intelligence, Tor exit nodes, known malicious IP lists, and unusual countries for your organization are all red flags, exactly as with CloudTrail investigations. Also check gcp.audit.request_metadata.caller_supplied_user_agent: legitimate automation has consistent, expected user agents (google-cloud-sdk gcloud/x.x.x, google-api-python-client, Terraform); a mismatched or unusual user agent for a given identity's normal behavior is worth investigating.\n\n` +
        `**Step 3: Establish the WHAT and the OUTCOME**\n\n` +
        `Read gcp.audit.method_name and gcp.audit.service_name together. This tells you the exact action and which API/service it targeted. Then always check gcp.audit.status.code: a value of 0 means the call succeeded; a non-zero value (commonly 7 for PERMISSION_DENIED, 5 for NOT_FOUND) means it was rejected. A flood of PERMISSION_DENIED (status.code 7) calls from one identity is a strong signal of an attacker probing for working permissions: the same pattern you'd flag as repeated AccessDenied in CloudTrail.\n\n` +
        `**Step 4: Pivot and Correlate**\n\n` +
        `Once you have one suspicious event, pivot in your SIEM on the same gcp.audit.request_metadata.caller_ip and the same principal_email across a wider time window (hours to days). Attackers rarely perform just one action. Look for the full sequence: initial access (how was the credential obtained, a leaked key, a stolen metadata-server token, a phished human account?), reconnaissance (list/get calls used to map out the project), privilege escalation (SetIamPolicy or CreateServiceAccountKey), and the actual objective (data access from a bucket, or resource creation for crypto-mining). Also check the gcp.project.id, attackers sometimes deliberately target a less-monitored project, or one they've newly gained access to via an over-broad organization-level binding.\n\n` +
        `**Step 5: Weigh Severity by Log Type and Action, Not Just Identity**\n\n` +
        `As you saw in the CI/CD benign-true-positive exercise (the rule fired correctly on a real call, and the documented pipeline made it authorized), the same broadly-permissioned service account can generate both benign and critical events. Always weigh: is this an ADMIN_ACTIVITY or DATA_ACCESS log_type, and within that, is the method_name read-only (list, get) or state-changing (create, delete, SetIamPolicy)? Does it touch IAM, service-account keys, or bucket public bindings (high blast radius) versus routine describe/list calls (low blast radius)? A fast mental checklist (WHO, WHERE, WHAT, OUTCOME, PATTERN) is enough to triage the overwhelming majority of GCP audit-log-based alerts within the first few minutes, and it maps almost one-to-one onto the CloudTrail triage process if you already know AWS.`,
      codeExample:
        "GCP AUDIT LOG TRIAGE CHECKLIST\n" +
        "=======================================================\n" +
        "1. WHO    gcp.audit.authentication_info.principal_email\n" +
        "          -> human account, service account, or the\n" +
        "             (allUsers / allAuthenticatedUsers show up in\n" +
        "             bindings, never as the caller)\n" +
        "\n" +
        "2. WHERE  gcp.audit.request_metadata.caller_ip / UA\n" +
        "          -> internal GCP range, known office IP, or\n" +
        "             unfamiliar/malicious external IP?\n" +
        "\n" +
        "3. WHAT   gcp.audit.method_name + service_name\n" +
        "          -> exact action + which API/service\n" +
        "\n" +
        "4. OUTCOME gcp.audit.status.code\n" +
        "          -> 0 = succeeded, non-zero = denied/failed\n" +
        "          -> a FLOOD of status.code 7 (PERMISSION_DENIED)\n" +
        "             = attacker probing\n" +
        "\n" +
        "5. PATTERN pivot on same caller_ip / principal_email\n" +
        "          across time -> recon -> privesc -> objective?\n" +
        "=======================================================\n\n" +
        "EXAMPLE SIEM QUERY (pseudo-syntax)\n" +
        "=======================================================\n" +
        "SELECT ts, method_name, service_name, caller_ip,\n" +
        "       principal_email, status_code\n" +
        "FROM gcp_audit_logs\n" +
        "WHERE caller_ip = '203.0.113.47'\n" +
        "  AND ts BETWEEN '2026-05-19T00:00:00Z'\n" +
        "             AND '2026-05-19T12:00:00Z'\n" +
        "ORDER BY ts ASC;\n" +
        "=======================================================",
      checkpoint: {
        question: "According to the reading's triage checklist, what does a gcp.audit.status.code value of 7 typically indicate?",
        options: [
          "PERMISSION_DENIED",
          "The call succeeded",
          "NOT_FOUND",
          "The call is still pending",
        ],
        answer: 0,
        explanation: "The reading states that status.code 0 means success, while a non-zero value like 7 commonly means PERMISSION_DENIED (5 commonly means NOT_FOUND): a flood of status.code 7 calls signals an attacker probing for working permissions.",
      },
    },

    // ── Log Analysis: unauthorized SA key minted — precedes the flag ─────────
    {
      type: "log_analysis" as const,
      id: "gcp-la-sakey",
      heading: "Persistence: A New Service-Account Key Appears",
      context:
        "Six minutes before svc-data granted itself Owner, this IAM event fired from the same external IP. Service-account keys are long-lived credentials that work from anywhere. Read what was just created, and note WHO created it versus WHICH account the key belongs to.",
      event: createSaKeyEvent,
      questions: [
        {
          question:
            "The method_name is google.iam.admin.v1.CreateServiceAccountKey, status.code is 0, and the response returns a USER_MANAGED key. Why is minting a user-managed key on a service account a persistence red flag here?",
          options: [
            "Likely routine rotation: pipelines mint fresh user-managed keys on a schedule, so one new key means little",
            "It succeeded, and a USER_MANAGED JSON key is long-lived and works from anywhere: access outliving the session",
            "User-managed keys only work from inside the project's VPC, so the external caller cannot use this new key",
            "It grants nothing on its own; a key only becomes usable once a matching SetIamPolicy call activates it",
          ],
          answer: 1,
          explanation:
            "CreateServiceAccountKey with status.code 0 succeeded, and a USER_MANAGED key is a downloadable JSON credential with no automatic expiry that authenticates from anywhere. Google discourages user-managed keys precisely because they become long-lived, portable secrets: exactly what an attacker wants for persistence (T1098.001). Minting this key minutes before the Owner escalation is the attacker establishing a foothold that outlives the current session; response.key_id identifies the credential to hunt for and revoke. “Routine rotation” does not fit the evidence: a scheduled rotation would come from the expected automation at its usual time and place, not from an unfamiliar external IP at 02:41. “Only work from inside the project's VPC” is false. That portability is the whole risk. “Activated by SetIamPolicy” confuses two things: a key authenticates as its service account immediately, while SetIamPolicy changes what that account is allowed to do. Note also that the caller in principal_email is not the account named in request.name. Read both fields before the next task.",
          xp: 25,
        },
      ],
    },

    // ── Flag: extract value from raw Cloud Audit Log block ──────────────────
    {
      type: "flag" as const,
      id: "gcp-f1",
      prompt:
        "The key in the event above belongs to svc-data, but svc-data is not necessarily the identity that asked for it. Which service account actually made the CreateServiceAccountKey call: the credential the attacker already held before the escalation began? Enter its name exactly as it appears before the @ sign.",
      answer: "web-frontend",
      hint: "The account a key is created FOR and the account that made the request are recorded in two different fields.",
      xp: 25,
    },

    // ── Reading 6 (context for the flag event): metadata theft + key creation chain ──
    {
      type: "reading" as const,
      id: "gcp-r6",
      heading: "Metadata-Server Theft, Unauthorized Key Creation, and Why the Order of Events Matters",
      content:
        `The event referenced in the flag question above is the missing link that ties the whole incident timeline together: how did the attacker first get a foothold that let them later call SetIamPolicy from an external Tor IP?\n\n` +
        `**Reconstructing the Attack Chain**\n\n` +
        `Look closely at the CreateServiceAccountKey event: it was called by web-frontend@nexacorp-prod.iam.gserviceaccount.com, NOT by svc-data itself, but the key it created belongs to svc-data. The entry's resource_name holds only the target account's numeric ID, so read request.name to see which account the key is for. This is the signature of a classic **lateral privilege chain**: the attacker first compromised a public-facing web application (likely via an SSRF vulnerability reaching the Compute Engine metadata server, exactly as described in the earlier reading on metadata-server credential theft, stealing the web-frontend service account's live token). That web-frontend service account, in turn, had been over-permissioned with iam.serviceAccountKeys.create rights on OTHER service accounts in the project: a common but dangerous misconfiguration. Using that stolen token, the attacker minted a brand-new, long-lived JSON key (key_id bd73ffdacf96caac9700a969c52195bb1dec8180) for the far more powerful svc-data service account. From that point forward, the attacker no longer needed the original stolen web-frontend token at all. They now held a standalone, indefinitely-valid credential for svc-data, which is exactly what was used minutes later, from an external Tor IP, to call SetIamPolicy and self-grant roles/owner.\n\n` +
        `**Why This Pattern Is So Dangerous**\n\n` +
        `This chain: compromise a low-value, internet-facing identity via SSRF, then use a narrow-but-overlooked permission (iam.serviceAccountKeys.create) to mint a fresh credential for a higher-value identity. This lets an attacker "cash out" a temporary metadata-server foothold into a permanent, portable credential that works from anywhere, indefinitely. This is precisely why iam.serviceAccountKeys.create should be treated as a highly sensitive permission and restricted to only the humans and automation that genuinely need to mint keys, and why any CreateServiceAccountKey event targeting a DIFFERENT service account than the one making the call deserves immediate scrutiny.\n\n` +
        `**Defensive Best Practices Every SOC Should Verify**\n\n` +
        `- Disable service-account key creation at the organization level wherever possible (an Organization Policy constraint, iam.disableServiceAccountKeyCreation), forcing workloads to use attached, short-lived credentials instead\n` +
        `- Alert immediately and unconditionally on CreateServiceAccountKey, SetIamPolicy grants of roles/owner or roles/editor, and any SetIamPolicy that binds allUsers or allAuthenticatedUsers to a bucket\n` +
        `- Enable Data Access audit logging on Cloud Storage and other sensitive services, not just the always-on Admin Activity logs, and enable Cloud Storage usage logs on sensitive buckets, since audit logs never record anonymous reads of public objects\n` +
        `- Enable Security Command Center Premium, including its Public bucket ACL and Persistence: IAM Anomalous Grant findings\n` +
        `- Regularly review which service accounts hold basic roles (Owner/Editor) and replace them with narrowly-scoped predefined or custom roles`,
      codeExample:
        "FULL ATTACK CHAIN: SSRF -> STOLEN TOKEN -> NEW KEY -> PRIVESC\n" +
        "=======================================================\n" +
        "02:3x  SSRF against public web app on Compute Engine VM\n" +
        "       reaches metadata server, steals web-frontend\n" +
        "       service account's live access token\n" +
        "\n" +
        "02:41  CreateServiceAccountKey  Using the stolen token,\n" +
        "       attacker mints a NEW long-lived JSON key for the\n" +
        "       more powerful svc-data service account\n" +
        "       (key_id: bd73ffdacf96caac9700a969c52195bb1dec8180)\n" +
        "\n" +
        "02:47  SetIamPolicy  Using the freshly minted svc-data key\n" +
        "       from an external Tor IP, attacker grants svc-data\n" +
        "       roles/owner on the entire project\n" +
        "\n" +
        "03:05  anonymous GET (allUsers)  Customer export bucket\n" +
        "       read via usage logs only, no audit entry\n" +
        "=======================================================\n\n" +
        "WHY THE PERMISSION iam.serviceAccountKeys.create MATTERS\n" +
        "=======================================================\n" +
        "A compromised LOW-value identity that can mint keys for a\n" +
        "HIGH-value identity effectively inherits that identity's\n" +
        "power, permanently, until the key is revoked. SOC rule of\n" +
        "thumb: any CreateServiceAccountKey call targeting a\n" +
        "DIFFERENT service account than the caller = automatic\n" +
        "HIGH/CRITICAL severity, investigate immediately.\n" +
        "=======================================================",
    },

    // ── Reading 8: Escalation and persistence through the control plane ─────
    {
      type: "reading" as const,
      id: "gcp-r8",
      heading: "Running Code as Someone Stronger: actAs Deployments, Startup Scripts and Project SSH Keys",
      content:
        `GCP's control plane can run code for you, and every way it does so carries an identity: the service account a Cloud Run service or a Cloud Function runs as, and the root account a VM's startup script runs as. This reading teaches you to recognize, in Cloud Audit Logs, when an attacker uses those mechanisms to act with more privilege than the account they stole, or to keep a way back into the VMs.\n\n` +
        `**1. Deploying as a stronger service account (iam.serviceAccounts.actAs)**\n\n` +
        `When you deploy a Cloud Run service (methodName google.cloud.run.v2.Services.CreateService, serviceName run.googleapis.com) or a Cloud Function (google.cloud.functions.v2.FunctionService.CreateFunction, serviceName cloudfunctions.googleapis.com), you name the service account it runs as, and GCP checks one permission on that account: iam.serviceAccounts.actAs, granted by the role Service Account User. Whoever holds actAs on an account can deploy code that runs as it. If an engineer, or a release account, holds actAs on a powerful account (an admin used by a pipeline, a warehouse administrator), stealing that engineer's session or the release key is enough to run code with the powerful account's rights. The code reads the account's token from the metadata server, and the token is then used wherever the attacker likes. Because a deployed revision runs as that account, the later calls in the audit log carry the strong account as principalEmail, not the stolen one.\n\n` +
        `What to read: the CreateService or CreateFunction entry names the runtime account in its request (service.template.service_account for Cloud Run, function.service_config.service_account_email for Functions). Compare it with the account that service has always run as. Then follow the runtime account: a CreateServiceAccountKey on itself, a SetIamPolicy, or Secret Manager and BigQuery reads called from an address outside Google's serving range, minutes after a deployment, mean the token left the service. A short-lived function (created, used, then DeleteFunction within the hour) is the same move with the evidence cleaned up.\n\n` +
        `**2. Startup scripts (compute.instances.setMetadata)**\n\n` +
        `A VM runs the metadata key startup-script (or startup-script-url) as root at every boot, through the guest agent's google_metadata_script_runner. The change is one Admin Activity entry: methodName v1.compute.instances.setMetadata, serviceName compute.googleapis.com, permission compute.instances.setMetadata, the instance as the resource and the key name in the request. An attacker who can set metadata usually follows it with v1.compute.instances.reset to run the script now. On the VM, the EDR then shows google_metadata_script_runner as the parent of whatever the script does: a download with curl, a new systemd unit, a binary in /var/tmp. A startup script set by a person from the console or gcloud, on a VM whose scripts the infrastructure repository otherwise manages, is the anomaly; Terraform from the CI runners is the normal case.\n\n` +
        `**3. Project-wide SSH keys (setCommonInstanceMetadata)**\n\n` +
        `The project metadata key ssh-keys is copied to every VM that does not enforce OS Login. One entry, v1.compute.projects.setCommonInstanceMetadata with the key ssh-keys, can therefore open SSH to dozens of machines for a user name that exists nowhere else. The tell is that pair: the metadata change in the audit log, and sshd sessions for a new local user on several VMs right after. OS Login (enable-oslogin set to TRUE) ties SSH to IAM identities and makes metadata keys ignored, which is why turning it on is also the fix.\n\n` +
        `**False positives**\n\n` +
        `Release pipelines legitimately deploy as their own runtime accounts every day, and configuration management sets startup scripts on new VMs. What separates them is the caller (the CI account from the runners' address, through Terraform or a pipeline's gcloud run deploy), the target identity (the same narrow runtime account as every previous revision) and a change record. A person's session from a hosting address, a runtime account that never ran that service before, or an image from a registry outside the company's projects are what the SOC escalates.`,
      codeExample:
        "WHAT TO PULL FROM THE AUDIT LOG\n" +
        "=======================================================\n" +
        "Deploy as another account:\n" +
        "  methodName=google.cloud.run.v2.Services.CreateService\n" +
        "    request.service.template.service_account = ?\n" +
        "  methodName=google.cloud.functions.v2.FunctionService.CreateFunction\n" +
        "    request.function.service_config.service_account_email = ?\n" +
        "  Then: that account calling CreateServiceAccountKey /\n" +
        "    SetIamPolicy / AccessSecretVersion from an outside callerIp\n" +
        "\n" +
        "Startup script:\n" +
        "  methodName=v1.compute.instances.setMetadata  (key startup-script)\n" +
        "  methodName=v1.compute.instances.reset        (run it now)\n" +
        "  EDR: google_metadata_script_runner -> curl / systemd unit\n" +
        "\n" +
        "Project SSH key:\n" +
        "  methodName=v1.compute.projects.setCommonInstanceMetadata\n" +
        "    (key ssh-keys)\n" +
        "  EDR: sshd sessions for a new local user on several VMs\n" +
        "=======================================================",
    },

    // ── Question: actAs escalation ──────────────────────────────────────────
    {
      type: "question" as const,
      id: "gcp-q4",
      question:
        "An engineer's Okta session signs in from a hosting provider. Six minutes later the audit log shows google.cloud.run.v2.Services.CreateService by that engineer for a new service whose request names deploy-admin as its runtime account. Eight minutes after that, deploy-admin calls CreateServiceAccountKey on itself from an address outside Google. The engineer holds no admin role. How did the engineer's account reach admin power?",
      options: [
        "The engineer holds iam.serviceAccounts.actAs on deploy-admin, so the new service runs as deploy-admin and its token can be carried out of it",
        "Cloud Run grants every new service the Owner role on the project for its first hour, so any deployment briefly has admin rights",
        "CreateService copies the deploying user's own roles into the service, so the key was minted with the engineer's rights",
        "The hosting-provider sign-in bypassed IAM entirely, so the engineer's calls were not checked against any role",
      ],
      answer: 0,
      explanation:
        "Deploying a service that runs as an account requires iam.serviceAccounts.actAs on that account (the Service Account User role), and the running code can read that account's access token from the metadata server. With actAs on deploy-admin, the stolen session can run code as deploy-admin and carry its token out, which is why the next calls show deploy-admin as the principal, from outside. Cloud Run grants no temporary Owner role to new services. A deployment does not inherit the deployer's roles: it runs with the named runtime account's roles, which is exactly the problem here. The sign-in location changes nothing about IAM checks; every call was authorized, only for an account the attacker should never have reached.",
      xp: 20,
    },

    // ── Reading 9: Data leaving and the SOC going blind ──────────────────────
    {
      type: "reading" as const,
      id: "gcp-r9",
      heading: "Data Leaving and Logs Going Quiet: Public Buckets, BigQuery Exports, Sinks and Exclusions",
      content:
        `Two kinds of Google Cloud change matter more than their size suggests: the ones that move data out of the company's projects without a download anyone logs, and the ones that stop the audit stream reaching the SOC. This reading teaches you which audit entries mark each, and which evidence will not exist at all.\n\n` +
        `**1. A bucket opened to everyone**\n\n` +
        `A bucket becomes public through a binding for allUsers (anyone on the internet) or allAuthenticatedUsers (anyone with any Google account, which is just as public). The entry is methodName storage.setIamPermissions, serviceName storage.googleapis.com, resource projects/_/buckets/NAME, with the change in serviceData.policyDelta (action ADD, role roles/storage.objectViewer, member allUsers). Most organizations set public access prevention, which makes such a grant ineffective; turning it off is a separate storage.buckets.update with iamConfiguration.publicAccessPrevention set to inherited. The critical fact for the investigation: Cloud Audit Logs do not record reads of objects that are publicly readable. Once allUsers can read, a download leaves no Data Access entry. So the exposure is measured as a window (from the ADD to the REMOVE) and a list of what was in the bucket during it (storage.objects.list and the objects written before), never as a list of downloads. An open-then-close within the hour by the same principal is the pattern of someone who wanted a download nobody could see.\n\n` +
        `**2. BigQuery data leaving the projects**\n\n` +
        `BigQuery writes its Data Access log even when nothing else does, so its trail is rich. A query is google.cloud.bigquery.v2.JobService.InsertJob, with the bytes processed in the job statistics; direct row reads are google.cloud.bigquery.v2.TableDataService.List (permission bigquery.tables.getData). Data leaves in two ways. An extract job (InsertJob with an extract configuration) writes a table to gs:// destination URIs: a bucket in no project of the company is the exfiltration. A dataset share is google.iam.v1.IAMPolicy.SetIamPolicy on projects/P/datasets/D adding roles/bigquery.dataViewer for an outside member; the outside account then queries from its own project, and its jobs still appear in your log because they read your tables. A staging table deleted, or a share removed, minutes later is cleanup, not remediation.\n\n` +
        `**3. Sinks and exclusions: blinding the SOC**\n\n` +
        `Cloud Logging routes entries through sinks: _Required (Admin Activity and a few others, which cannot be changed or excluded), _Default (everything else) and any export sink, such as the one feeding the SIEM. Three changes reduce what the SOC sees, all in the Admin Activity log with serviceName logging.googleapis.com: google.logging.v2.ConfigServiceV2.DeleteSink (the export disappears, and the SIEM receives nothing more from the project), UpdateSink with a narrower filter (one service or one principal silently dropped), and CreateExclusion (entries matching a filter are dropped before sinks see them). Because Admin Activity entries cannot be excluded, an attacker who excludes Secret Manager reads still leaves every SetIamPolicy and CreateServiceAccountKey in view. What the SOC needs is the companion detection: an alert on any logging configuration change by a principal that is not the logging pipeline, and a log-source health alert when a project's volume drops to zero. After a deleted sink, the entries for the gap are still in Cloud Logging inside the project and must be read back there.\n\n` +
        `**False positives**\n\n` +
        `Website asset buckets are public by design, analysts export query results to the company's own buckets every day, and platform teams add exclusions to cut cost (health checks, debug logs). Check the bucket's purpose, whether the destination bucket belongs to a company project, and whether an exclusion's filter touches security services (secretmanager, iam, cloudresourcemanager) or only noise.`,
      codeExample:
        "ENTRIES THAT MATTER\n" +
        "=======================================================\n" +
        "Public bucket:\n" +
        "  storage.setIamPermissions  policyDelta ADD allUsers /\n" +
        "                             allAuthenticatedUsers\n" +
        "  storage.buckets.update     publicAccessPrevention -> inherited\n" +
        "  (no Data Access entry for reads of public objects)\n" +
        "\n" +
        "BigQuery leaving:\n" +
        "  JobService.InsertJob    extract destinationUris gs://<not ours>\n" +
        "  IAMPolicy.SetIamPolicy  on datasets/D, member user:<outside>\n" +
        "  TableDataService.List   direct row reads\n" +
        "\n" +
        "Blinding:\n" +
        "  ConfigServiceV2.DeleteSink / UpdateSink / CreateExclusion\n" +
        "  _Required (Admin Activity) can never be excluded\n" +
        "=======================================================",
    },

    // ── Question: public bucket exposure ────────────────────────────────────
    {
      type: "question" as const,
      id: "gcp-q5",
      question:
        "An account added allUsers as roles/storage.objectViewer on the bucket holding database exports at 20:39 and removed it at 21:19. Data Access logging is on for Cloud Storage in this project. Your manager asks for the list of files that were downloaded during those forty minutes. What do you answer?",
      options: [
        "That list cannot come from Cloud Audit Logs: reads of publicly readable objects are not logged, so the answer is the exposure window and every object in the bucket during it",
        "Pull storage.objects.get from the Data Access log for the window: with Data Access logging on, every download is recorded with the caller's address",
        "Pull the downloads from the Admin Activity log, which records every access to a bucket whose IAM policy changed",
        "Nothing was exposed, because the binding was removed within an hour and Cloud Storage waits an hour before applying public grants",
      ],
      answer: 0,
      explanation:
        "Cloud Audit Logs do not record access to objects that allUsers or allAuthenticatedUsers can read, even with Data Access logging on, so no list of downloads exists in them. The honest answer is the exposure: the bucket was readable by anyone for forty minutes, and everything it held in that window (from storage.objects.list and the writes before) must be treated as disclosed. Data Access logging covers authorized, non-public reads only. The Admin Activity log records the policy change itself, not the reads that follow. A public grant takes effect immediately, so removing it after forty minutes limits the window but does not undo it.",
      xp: 20,
    },

    // ── Reading 7: Containment actions once compromise is confirmed ─────────
    {
      type: "reading" as const,
      id: "gcp-r7",
      heading: "Containing a Compromised GCP Identity",
      content:
        `Every reading so far in this room has built one skill: reading Cloud Audit Logs closely enough to say, with confidence, "this service account is compromised" or "this user's credentials were stolen." That skill is necessary, but it is not the job. The moment you have confirmed compromise (like the svc-data key theft and self-granted roles/owner from the previous reading) the investigation pauses and containment begins. This reading covers the concrete, hands-on actions a SOC analyst directs (or performs, depending on your organization's IR runbook) the moment a GCP identity is confirmed compromised, using the same real gcloud commands your cloud team would actually run.\n\n` +
        `**Step 1: Disable the Compromised Key, Never Delete It First**\n\n` +
        `If the compromise traces back to a service account key (as it does in the svc-data case), the very first action is to disable that specific key: gcloud iam service-accounts keys disable KEY_ID --iam-account=SA_EMAIL. Disabling immediately blocks the key from authenticating anything, which is the goal, but it deliberately stops short of deleting it. This mirrors the exact same discipline you'd apply to a leaked AWS IAM access key: delete is irreversible, so if a legitimate workload still used the key you cannot bring it back, whereas a disabled key can be re-enabled. The audit-log history survives either way, because the key ID stays in past Cloud Audit Log entries. But a disabled key still exists, still shows up in gcloud iam service-accounts keys list, and can be examined, timestamped, and referenced throughout the rest of the investigation, only after root cause is fully understood and evidence is preserved should the key be deleted for good, usually as part of formal eradication rather than the first containment step.\n\n` +
        `**Step 2: Freeze the Identity's Permissions by Removing IAM Bindings**\n\n` +
        `Disabling a key stops that one specific credential, but if the attacker escalated privileges (as in the SetIamPolicy self-grant of roles/owner), the compromised service account itself may still hold dangerous permissions that could be exercised through some other credential you haven't found yet: an attached VM, a second key, an OAuth token. To freeze the identity's actual permissions at the project level, remove its IAM policy binding directly: gcloud projects remove-iam-policy-binding PROJECT_ID --member="serviceAccount:SA_EMAIL" --role="ROLE". Run this for every role the compromised principal holds, starting with the highest-privilege one (roles/owner first). This step is what actually neutralizes the identity's power in GCP, independent of which specific credential the attacker is holding, and it can be done in parallel with, not only after, disabling the key.\n\n` +
        `**Step 3: Isolate, Don't Delete, a Compromised Compute Engine Instance**\n\n` +
        `If the compromise chain touched a Compute Engine VM (for example, the SSRF-exploited web-frontend host from the earlier reading) the instinct to shut it down or delete it immediately is understandable, but wrong. Deleting the instance destroys its disk, its memory state, and any chance of understanding how the attacker got in or what else they touched. Instead, isolate it at the network layer: tag the instance (gcloud compute instances add-tags INSTANCE_NAME --tags=quarantined --zone=ZONE), then apply a deny-all VPC firewall rule scoped to that tag (gcloud compute firewall-rules create quarantine-deny-egress --network=VPC_NAME --direction=EGRESS --action=DENY --rules=all --destination-ranges=0.0.0.0/0 --target-tags=quarantined --priority=0, and the same for --direction=INGRESS). Because firewall rules in GCP are evaluated by priority, a priority=0 deny-all rule overrides any looser rule the instance was previously covered by, cutting off both inbound and outbound traffic while leaving the VM itself (and everything on its disk and in its running memory) completely intact for forensics.\n\n` +
        `**Step 4: Snapshot the Disk Before Anything Destructive Happens**\n\n` +
        `Isolating an instance stops the bleeding, but it does not preserve evidence on its own: a running VM's disk can still change, and any later remediation step (rebuilding the instance, patching it, restoring from an older image) risks overwriting exactly the data you'd need to reconstruct the attack. Before any such step, take a point-in-time snapshot of the instance's persistent disk: gcloud compute disks snapshot DISK_NAME --snapshot-names=SNAPSHOT_NAME --zone=ZONE. This snapshot becomes the forensic record. It can be mounted read-only on a separate, clean investigation VM for deep analysis without ever touching the (now isolated) original.\n\n` +
        `**The Pattern This Room Has Been Building Toward**\n\n` +
        `Notice the order across all four steps: disable/isolate first, preserve evidence, and only THEN move to full eradication (permanent key deletion, instance rebuild, credential rotation for every identity the attacker touched). This is the same isolate-first, understand-fully, then-eradicate sequence taught generally in this platform's Incident Response Methodology room, applied here with GCP-specific tooling, and it is the same disable-don't-delete discipline you'd apply to a leaked AWS access key, just spoken in gcloud instead of the AWS CLI. Reading the audit trail tells you what happened; containment is what you actually do about it, and doing it in the wrong order can cost you the evidence you need to close the incident properly.`,
      codeExample:
        "GCP CONTAINMENT COMMANDS -- IN ORDER\n" +
        "=======================================================\n" +
        "1. Disable the compromised key (NOT delete)\n" +
        "   gcloud iam service-accounts keys disable KEY_ID \\\n" +
        "     --iam-account=SA_EMAIL\n" +
        "\n" +
        "2. Freeze permissions -- remove IAM policy binding(s)\n" +
        "   gcloud projects remove-iam-policy-binding PROJECT_ID \\\n" +
        "     --member=\"serviceAccount:SA_EMAIL\" \\\n" +
        "     --role=\"roles/owner\"\n" +
        "\n" +
        "3. Isolate a compromised VM -- tag + deny-all firewall\n" +
        "   gcloud compute instances add-tags INSTANCE_NAME \\\n" +
        "     --tags=quarantined --zone=ZONE\n" +
        "\n" +
        "   gcloud compute firewall-rules create quarantine-deny-egress \\\n" +
        "     --network=VPC_NAME --direction=EGRESS --action=DENY \\\n" +
        "     --rules=all --destination-ranges=0.0.0.0/0 \\\n" +
        "     --target-tags=quarantined --priority=0\n" +
        "\n" +
        "4. Preserve evidence -- snapshot the disk BEFORE any\n" +
        "   destructive remediation step\n" +
        "   gcloud compute disks snapshot DISK_NAME \\\n" +
        "     --snapshot-names=SNAPSHOT_NAME --zone=ZONE\n" +
        "=======================================================\n\n" +
        "WHY DISABLE, NOT DELETE\n" +
        "=======================================================\n" +
        "Disabled key  -> still listable, still referenceable in\n" +
        "                 the incident report, evidence intact\n" +
        "Deleted key   -> irreversible, cannot be undone if a\n" +
        "                 legitimate workload still used it\n" +
        "Audit logs    -> key_id stays in past log entries\n" +
        "                 either way\n" +
        "=======================================================",
      checkpoint: {
        question:
          "You've confirmed a GCP service account key was stolen and used to call SetIamPolicy. What is the correct FIRST containment action, and why?",
        options: [
          "Delete the stolen key outright, so it can never authenticate again",
          "Disable the stolen key, so it stops working but stays available to the investigation",
          "Snapshot the project's disks, so evidence is safe before any credential changes",
          "Rotate every key in the project at once, so no stolen key can be missed",
        ],
        answer: 1,
        explanation:
          "Disabling the specific compromised key stops it from authenticating immediately while preserving it for the investigation. You can still list it, timestamp it, and tie it to specific malicious API calls in your incident report. Deleting the key is irreversible: it cannot be undone if a legitimate workload depended on it, and the key is no longer listable for inspection. Snapshotting disks preserves evidence, but this room's order puts that after disabling and isolating: while you copy disks, the stolen key still works. Rotating every key in the project at once is disruptive, breaks unrelated legitimate workloads, and isn't targeted at the actual compromised credential.",
      },
    },
  ],
};

export default [gcpRoom];
