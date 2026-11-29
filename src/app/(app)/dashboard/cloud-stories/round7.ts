/**
 * Cloud round 7 (Team Training cloud use cases, one family per use case). Each family is a parametric template
 * with one Team Training variant (mode "team") and one single-player twin (mode "solo") that share the technique
 * and nothing else. No cryptocurrency (T1496 is out of scope). Briefs, verification and evidence ledgers:
 * docs/team-stories/round7/<family>/.
 *
 *  - round7-aws.ts : in-account IAM privilege escalation by a low-privilege principal
 *                    (iam:PassRole to an EC2 instance; CreatePolicyVersion set as default);
 *                    S3 bucket exposure (bucket policy; canned ACL); CloudTrail tampering (event selectors and
 *                    StopLogging; DeleteTrail); EC2 instance foothold (Systems Manager Run Command; EC2 Instance Connect)
 */
import type { AiStoryDef } from "../ai-stories/wave2";
import { CLOUD_R7_AWS_STORIES } from "./round7-aws";

export const CLOUD_ROUND7_STORIES: AiStoryDef[] = [...CLOUD_R7_AWS_STORIES];
