// Facts of the alert each covering record must match, shown above the evidence in change-check
// steps (src/components/rooms/mission/MissionPlayer.tsx). Keyed "<missionId>/<stepId>". Every value
// is a fact the learner already sees in the mission's alert; checkAgainst.test.ts guards that.
export const CHECK_AGAINST: Record<string, { label: string; value: string }[]> = {
  "ad-chg1/match": [
    {
      "label": "Host",
      "value": "DC01"
    },
    {
      "label": "Account",
      "value": "svc-patchmgmt"
    },
    {
      "label": "Date",
      "value": "2024-11-09"
    },
    {
      "label": "Time",
      "value": "03:12 UTC"
    }
  ],
  "adw-chg/cover": [
    {
      "label": "Account",
      "value": "svc-idsync"
    },
    {
      "label": "Source",
      "value": "MCU-IGA01"
    },
    {
      "label": "Target",
      "value": "OU=Staff"
    },
    {
      "label": "Time",
      "value": "01:00:14 UTC"
    }
  ],
  "agmon-cv1/covering": [
    {
      "label": "Target",
      "value": "trip-rebooker"
    },
    {
      "label": "Action",
      "value": "itinerary-mail"
    },
    {
      "label": "Date",
      "value": "2026-11-18"
    },
    {
      "label": "Time",
      "value": "13:05 UTC"
    }
  ],
  "aiir-cv1/covering": [
    {
      "label": "Account",
      "value": "d.marchetti"
    },
    {
      "label": "Action",
      "value": "claude_gdrive_integration_deleted"
    },
    {
      "label": "Date",
      "value": "2026-06-09"
    },
    {
      "label": "Time",
      "value": "02:31 UTC"
    }
  ],
  "aikey-cv1/covering": [
    {
      "label": "Role",
      "value": "ci-loadtest-runner"
    },
    {
      "label": "Source",
      "value": "192.0.2.10"
    },
    {
      "label": "Date",
      "value": "2026-11-19"
    },
    {
      "label": "Time",
      "value": "10:20 UTC"
    }
  ],
  "aisiem-cv1/covering": [
    {
      "label": "Account",
      "value": "t.lindqvist"
    },
    {
      "label": "Target",
      "value": "gm-ai-logs-euw1"
    },
    {
      "label": "Date",
      "value": "2026-11-24"
    },
    {
      "label": "Time",
      "value": "14:05 UTC"
    }
  ],
  "asset-chg1/cover": [
    {
      "label": "Host",
      "value": "SANDBOX-DET04"
    },
    {
      "label": "Date",
      "value": "2026-05-21"
    },
    {
      "label": "First seen",
      "value": "03:00:11"
    },
    {
      "label": "Last seen",
      "value": "03:02:58"
    }
  ],
  "azure-chg/cover": [
    {
      "label": "Target",
      "value": "nexacorpbackupsa"
    },
    {
      "label": "Account",
      "value": "sp-nightly-backup"
    },
    {
      "label": "Date",
      "value": "2026-06-15"
    },
    {
      "label": "Time",
      "value": "06:00:09 UTC"
    }
  ],
  "bec-chg1/match": [
    {
      "label": "Account",
      "value": "t.reyes"
    },
    {
      "label": "Action",
      "value": "New-InboxRule"
    },
    {
      "label": "Destination",
      "value": "a.walsh"
    },
    {
      "label": "Date",
      "value": "2026-03-02"
    }
  ],
  "cred-chg/cover": [
    {
      "label": "Account",
      "value": "svc_reportgen"
    },
    {
      "label": "Date",
      "value": "2026-06-08"
    },
    {
      "label": "First seen",
      "value": "09:12:40 UTC"
    },
    {
      "label": "Last seen",
      "value": "09:21:58 UTC"
    }
  ],
  "devreg-chg1/match": [
    {
      "label": "Account",
      "value": "p.oduya"
    },
    {
      "label": "Action",
      "value": "User registered security info"
    },
    {
      "label": "Date",
      "value": "2026-02-18"
    },
    {
      "label": "Time",
      "value": "11:05 UTC"
    }
  ],
  "doc-chg1/cover": [
    {
      "label": "Account",
      "value": "d.whitfield"
    },
    {
      "label": "Target",
      "value": "Azure Portal"
    },
    {
      "label": "Date",
      "value": "2026-06-03"
    },
    {
      "label": "Time",
      "value": "02:10 UTC"
    }
  ],
  "dsx-mx2/cover": [
    {
      "label": "Server",
      "value": "BKP-VEEAM-01"
    },
    {
      "label": "Account",
      "value": "svc-veeam-backup"
    },
    {
      "label": "Destination",
      "value": "meridianlawbackups"
    },
    {
      "label": "Session start",
      "value": "02:00"
    }
  ],
  "edge-mx2/cover": [
    {
      "label": "Host",
      "value": "SRV-APP-0044"
    },
    {
      "label": "Account",
      "value": "t.mendes"
    },
    {
      "label": "Date",
      "value": "5 November"
    },
    {
      "label": "Ran at",
      "value": "19:55:03"
    }
  ],
  "edr-chg1/cover": [
    {
      "label": "Host",
      "value": "SRV-DEPLOY-07"
    },
    {
      "label": "Module",
      "value": "ReportViewerCtl.dll"
    },
    {
      "label": "Date",
      "value": "2026-02-03"
    },
    {
      "label": "Time",
      "value": "15:10 UTC"
    }
  ],
  "enc-chg1/match": [
    {
      "label": "Host",
      "value": "WKS-IT03"
    },
    {
      "label": "Account",
      "value": "svc_maint"
    },
    {
      "label": "Date",
      "value": "2026-04-14"
    },
    {
      "label": "Time",
      "value": "02:10 UTC"
    }
  ],
  "es-cv1/covering": [
    {
      "label": "Source",
      "value": "10.30.8.15"
    },
    {
      "label": "Host",
      "value": "bw-sql-02, bw-file-01, bw-app-07"
    },
    {
      "label": "Date",
      "value": "2026-11-17"
    },
    {
      "label": "Time",
      "value": "22:16 UTC"
    }
  ],
  "esxf-cc1/cover": [
    {
      "label": "Host",
      "value": "sk-esx-01"
    },
    {
      "label": "Account",
      "value": "SKERRYLINE\\j.marchetti"
    },
    {
      "label": "Date",
      "value": "2026-07-11"
    },
    {
      "label": "Time",
      "value": "02:10 UTC"
    }
  ],
  "hja-cc1/cover": [
    {
      "label": "Host",
      "value": "TW-POS-07"
    },
    {
      "label": "Process",
      "value": "collect_inventory.js"
    },
    {
      "label": "Date",
      "value": "2026-11-19"
    },
    {
      "label": "Time",
      "value": "04:00 UTC"
    }
  ],
  "iracct-mx2/cover": [
    {
      "label": "Host",
      "value": "FLT-BILL02"
    },
    {
      "label": "Account",
      "value": "ovaudrey"
    },
    {
      "label": "Date",
      "value": "2026-11-26"
    },
    {
      "label": "Time",
      "value": "02:00 UTC"
    }
  ],
  "iracq-mx2/cover": [
    {
      "label": "Role",
      "value": "oak-ir-evidence-owner"
    },
    {
      "label": "Target",
      "value": "INC0071564/delivery-01/"
    },
    {
      "label": "Action",
      "value": "PutObjectLockRetention"
    },
    {
      "label": "Date",
      "value": "2026-11-13"
    }
  ],
  "ircld-mx2/cover": [
    {
      "label": "Role",
      "value": "Owner"
    },
    {
      "label": "Principal",
      "value": "77b6b8be-de69-4077-99e0-eff9566152c0"
    },
    {
      "label": "Target",
      "value": "rg-claims-analytics"
    },
    {
      "label": "Date",
      "value": "2026-11-24"
    }
  ],
  "irerad-cc1/cover": [
    {
      "label": "Host",
      "value": "NS-ENG07"
    },
    {
      "label": "Account",
      "value": "svc_swdeploy"
    },
    {
      "label": "Task",
      "value": "\\NorrlandIT\\MES-PatchReboot"
    },
    {
      "label": "Date",
      "value": "2026-11-26"
    }
  ],
  "irevtx-mx2/cover": [
    {
      "label": "Host",
      "value": "SB-DEPOT-03"
    },
    {
      "label": "Log",
      "value": "Security"
    },
    {
      "label": "Max size",
      "value": "536870912"
    }
  ],
  "irlc-mx2/cover": [
    {
      "label": "Source",
      "value": "10.40.8.15"
    },
    {
      "label": "Date",
      "value": "13 October"
    },
    {
      "label": "Scan from",
      "value": "20:48:30"
    },
    {
      "label": "Scan until",
      "value": "21:03:44"
    }
  ],
  "irlegal-mx2/cover": [
    {
      "label": "Hold",
      "value": "LH-ARB-07"
    },
    {
      "label": "Custodians",
      "value": "9"
    },
    {
      "label": "Date",
      "value": "23 Nov"
    },
    {
      "label": "Time",
      "value": "11:05 UTC"
    }
  ],
  "irncon-cc1/cover": [
    {
      "label": "Source",
      "value": "10.30.5.20"
    },
    {
      "label": "Destination",
      "value": "10.30.12.61"
    },
    {
      "label": "Date",
      "value": "2026-11-26"
    },
    {
      "label": "Time",
      "value": "13:02 UTC"
    }
  ],
  "irnet-mx2/cover": [
    {
      "label": "Address",
      "value": "10.10.40.112"
    },
    {
      "label": "Polls every",
      "value": "600 seconds"
    },
    {
      "label": "Since",
      "value": "Monday"
    }
  ],
  "irpir-cc1/cover": [
    {
      "label": "Host",
      "value": "sba-park-web01"
    },
    {
      "label": "Process",
      "value": "cmd.exe /c whoami"
    },
    {
      "label": "Date",
      "value": "2026-11-20"
    },
    {
      "label": "Time",
      "value": "13:41 UTC"
    }
  ],
  "irrca-cc1/cover": [
    {
      "label": "Account",
      "value": "rdalgety"
    },
    {
      "label": "Source",
      "value": "198.51.100.61"
    },
    {
      "label": "Date",
      "value": "2026-09-18"
    },
    {
      "label": "Time",
      "value": "16:42 UTC"
    }
  ],
  "irready-mx1/cover": [
    {
      "label": "Account",
      "value": "bg-02"
    },
    {
      "label": "Date",
      "value": "17 November"
    },
    {
      "label": "Time",
      "value": "10:04:29"
    },
    {
      "label": "Source",
      "value": "203.0.113.40"
    }
  ],
  "irrec-cc1/cover": [
    {
      "label": "Target",
      "value": "cg-recovery-daily"
    },
    {
      "label": "Account",
      "value": "b.abernethy"
    },
    {
      "label": "Action",
      "value": "PutBackupVaultLockConfiguration"
    },
    {
      "label": "Date",
      "value": "2026-11-28"
    }
  ],
  "irval-cc1/cover": [
    {
      "label": "Account",
      "value": "e.pascoe@penmarric.example"
    },
    {
      "label": "Source",
      "value": "198.51.100.20"
    },
    {
      "label": "Date",
      "value": "2026-11-26"
    },
    {
      "label": "Time",
      "value": "09:42 UTC"
    }
  ],
  "lat-chg/cover": [
    {
      "label": "Target",
      "value": "SRV-APP11"
    },
    {
      "label": "Account",
      "value": "sysmgr_svc"
    },
    {
      "label": "Date",
      "value": "2026-07-03"
    },
    {
      "label": "Time",
      "value": "11:20:09 UTC"
    }
  ],
  "llmapi-cv1/covering": [
    {
      "label": "Role",
      "value": "ml-eval-batch"
    },
    {
      "label": "Source",
      "value": "203.0.113.88"
    },
    {
      "label": "Date",
      "value": "2026-11-04"
    },
    {
      "label": "Time",
      "value": "14:06 UTC"
    }
  ],
  "loganat-chg1/cover": [
    {
      "label": "Source",
      "value": "10.20.1.50"
    },
    {
      "label": "Destination",
      "value": "10.20.4.17"
    },
    {
      "label": "Date",
      "value": "2026-03-02"
    },
    {
      "label": "Time",
      "value": "02:10 UTC"
    }
  ],
  "malware-chg1/cover": [
    {
      "label": "Host",
      "value": "wks-mkt22"
    },
    {
      "label": "Process",
      "value": "PDFSuiteProEnterprise_Setup.exe"
    },
    {
      "label": "Date",
      "value": "2026-05-18"
    },
    {
      "label": "Time",
      "value": "11:02"
    }
  ],
  "mcia-chg1/cover": [
    {
      "label": "Host",
      "value": "WS-6820"
    },
    {
      "label": "Account",
      "value": "y.cohen"
    },
    {
      "label": "Date",
      "value": "2026-04-17"
    },
    {
      "label": "Time",
      "value": "11:02 UTC"
    }
  ],
  "mdf-chg1/cover": [
    {
      "label": "Host",
      "value": "FS-BACKUP-02"
    },
    {
      "label": "Account",
      "value": "svc-veeam-backup"
    },
    {
      "label": "Date",
      "value": "2026-04-20"
    },
    {
      "label": "Time",
      "value": "04:00 UTC"
    }
  ],
  "ot-cc1/cover": [
    {
      "label": "Source",
      "value": "172.20.5.9"
    },
    {
      "label": "Destination",
      "value": "172.20.5.41"
    },
    {
      "label": "Date",
      "value": "2026-08-19"
    },
    {
      "label": "Time",
      "value": "02:15 UTC"
    }
  ],
  "pcd-chg1/match": [
    {
      "label": "Host",
      "value": "cs-netmon01"
    },
    {
      "label": "Account",
      "value": "auid=1044"
    },
    {
      "label": "Process",
      "value": "tcpdump"
    },
    {
      "label": "Time",
      "value": "1774343141"
    }
  ],
  "remc-chg1/match": [
    {
      "label": "Account",
      "value": "j.tan@northgate-logistics.example"
    },
    {
      "label": "Target",
      "value": "c.reyes@northgate-logistics.example"
    },
    {
      "label": "Date",
      "value": "2026-05-08"
    }
  ],
  "rw-mx2/cover": [
    {
      "label": "Server",
      "value": "SRV-ARCHIVE-02"
    },
    {
      "label": "Account",
      "value": "svc-migrate"
    },
    {
      "label": "Destination",
      "value": "sharepoint-nexacorp"
    },
    {
      "label": "Time",
      "value": "2 March 23:10 UTC"
    }
  ],
  "secprod-cc1/cover": [
    {
      "label": "Source",
      "value": "10.44.8.15"
    },
    {
      "label": "Destination",
      "value": "10.44.20.30"
    },
    {
      "label": "Date",
      "value": "2026-05-12"
    },
    {
      "label": "Time",
      "value": "02:03 UTC"
    }
  ],
  "shai-cv1/covering": [
    {
      "label": "Account",
      "value": "c.reyes"
    },
    {
      "label": "Group",
      "value": "sg-cs-ai-pilot"
    },
    {
      "label": "Destination",
      "value": "assist.loadwise.example"
    },
    {
      "label": "Date",
      "value": "2026-11-16"
    }
  ],
  "soar-chg1/cause": [
    {
      "label": "Account",
      "value": "helpdesk-integration"
    },
    {
      "label": "Host",
      "value": "HD-API-01"
    },
    {
      "label": "Date",
      "value": "2024-11-19"
    },
    {
      "label": "Time",
      "value": "08:24 UTC"
    }
  ],
  "tls-chg1/match": [
    {
      "label": "Destination",
      "value": "10.40.1.40"
    },
    {
      "label": "Port",
      "value": "8007"
    },
    {
      "label": "Certificate",
      "value": "CN=pbs-appliance"
    }
  ],
  "uc-chg/cover": [
    {
      "label": "Account",
      "value": "719044852201"
    },
    {
      "label": "Role",
      "value": "secrets-rotation-lambda"
    },
    {
      "label": "Date",
      "value": "2026-07-09"
    },
    {
      "label": "Time",
      "value": "03:00:12 UTC"
    }
  ],
  "wazuh-m1/decide": [
    {
      "label": "Host",
      "value": "lnx-app03"
    },
    {
      "label": "Target",
      "value": "/etc/sudoers"
    },
    {
      "label": "Date",
      "value": "2026-02-11"
    },
    {
      "label": "Time",
      "value": "03:17 UTC"
    }
  ],
  "web-chg/cover": [
    {
      "label": "Source",
      "value": "203.0.113.190"
    },
    {
      "label": "Date",
      "value": "2026-06-14"
    },
    {
      "label": "First seen",
      "value": "09:41:55 UTC"
    },
    {
      "label": "Last seen",
      "value": "10:27:40 UTC"
    }
  ],
  "winproto-chg1/cover": [
    {
      "label": "Host",
      "value": "WKS-ENG44"
    },
    {
      "label": "Service",
      "value": "SolvixDeployAgent"
    },
    {
      "label": "Date",
      "value": "2026-05-13"
    },
    {
      "label": "Time",
      "value": "10:14 UTC"
    }
  ],
  "wls-chg/cover": [
    {
      "label": "Host",
      "value": "CVS-PRT-02"
    },
    {
      "label": "Account",
      "value": "adm-r.ishikawa"
    },
    {
      "label": "Date",
      "value": "2026-11-12"
    },
    {
      "label": "Time",
      "value": "10:05:31 UTC"
    }
  ]
};
