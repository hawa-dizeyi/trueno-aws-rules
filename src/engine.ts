// AUTO-GENERATED from trueno's private rules engine by scripts/extract.mjs.
// Edit the rules upstream and re-run the extractor; do not hand-edit here.
import type { AwsResource, RuleFinding, Severity, Category } from "./types";


// ─────────────────────────────────────────────────────────────────
// Resource intelligence rules.
//
// Takes a list of just-discovered resources and emits findings against the
// existing public.findings table. Each rule:
//   1. Decides whether a resource matches.
//   2. Computes a stable resource-level risk score increment (0..100).
//   3. Emits a finding tied to the resource via resource_id / region.
//
// The runner is responsible for handing in a scanId. Risk scores feed back
// into cloud_resources.risk_score via the runner (after applying each rule).
//
// Rules are intentionally simple and deterministic — Phase 10 can layer
// confidence scoring and ML on top of this surface.
// ─────────────────────────────────────────────────────────────────

const MODULE_ID = "resource-inventory";
const STALE_VOLUME_DAYS = 30;
const OLD_LAMBDA_RUNTIMES = new Set([
  "nodejs10.x",
  "nodejs12.x",
  "nodejs14.x",
  "nodejs16.x",
  "python2.7",
  "python3.6",
  "python3.7",
  "go1.x",
  "dotnet5.0",
  "dotnetcore3.1",
  "ruby2.5",
  "ruby2.7",
]);

const REQUIRED_TAGS = ["Environment", "Owner"];

// IAM access key hygiene thresholds. Conservative defaults — security
// teams typically rotate every 90d and treat keys unused for 90d as
// candidates for revocation. Both are tunable per-customer in a future
// settings surface; for now they live here.
const ACCESS_KEY_AGE_THRESHOLD_DAYS = 90;
const ACCESS_KEY_INACTIVITY_THRESHOLD_DAYS = 90;

/**
 * Audit-trail / control-plane services don't tag like compute resources do
 * (and what tags they do carry aren't workload-ownership signals), so skip
 * the missing-tags rule for them — otherwise every trail / recorder / rule
 * gets a noisy "missing Environment" finding.
 */
const SERVICES_EXEMPT_FROM_REQUIRED_TAGS = new Set([
  "iam",
  "cloudtrail",
  "config",
  "kms",
  "secrets-manager",
  "ssm-parameter",
  // VPC core networking — route tables / IGWs / endpoints rarely carry
  // workload-ownership tags. Subnets sometimes do, but tagging them is
  // platform-team policy, not workload policy, so leave the noise out.
  "vpc",
  // Container services — repos / clusters / nodegroups usually carry
  // build-time tags rather than ownership tags; exempt to avoid noise.
  "ecr",
  "ecs",
  "eks",
  // DynamoDB tables sometimes carry workload tags (and the
  // ListTagsOfResource call is cheap), but our scanner skips tag
  // enrichment to stay inside the budget, so the missing-tag rule
  // would always fire — exempt to keep the noise floor sane.
  "dynamodb",
  // API Gateway tags arrive on the API shape directly but most teams
  // tag at the resource level only, not the gateway. Exempt.
  "api-gateway",
  // CloudFront + Route 53 are global services. CloudFront tags require
  // a separate ListTagsForResource call we skip; Route 53 hosted zones
  // can be tagged but most teams don't. Exempt both.
  "cloudfront",
  "route53",
  // Cost-commitment + recommendation resources don't carry workload
  // ownership tags — they're billing artifacts. Exempt to suppress
  // noise.
  "reserved-instances",
  "savings-plans",
  "budgets",
  "cost-optimization-hub",
  // Phase B exempt services — security-service ingestion + messaging
  // + organizations + cloudwatch resources don't carry workload-
  // ownership tags by convention. Exempt to suppress noise.
  "security-hub",
  "guardduty",
  "inspector",
  "macie",
  "cloudwatch-alarms",
  "cloudwatch-logs",
  "organizations",
  "backup",
  "sqs",
  "sns",
  "step-functions",
  "eventbridge",
  "elasticache",
  "efs",
  "fsx",
  // Phase C — optional services. Same rationale as Phase B: workload
  // ownership tags rarely apply to these; exempt to keep noise low.
  "redshift",
  "opensearch",
  "docdb",
  "neptune",
  "timestream",
  "waf",
  "shield",
  "network-firewall",
  "global-accelerator",
  "glue",
  "athena",
  "kinesis",
  "msk",
  "emr",
  "marketplace-subscriptions",
]);

// Days-to-expiration threshold for the "expiring soon" rule on both
// Reserved Instances and Savings Plans. AWS doesn't auto-renew
// commitments, so the customer needs lead time to decide whether to
// re-up; 60 days is a typical procurement window for an annual term.
const COMMITMENT_EXPIRING_SOON_DAYS = 60;
const COMMITMENT_EXPIRING_CRITICAL_DAYS = 14;

// Savings Plans utilization floor — below this, the customer is paying
// for committed capacity they're not actually using. The AWS console
// flags 80%+ as "good" in its own UI; we use the same threshold.
const SAVINGS_PLAN_UTILIZATION_FLOOR = 80;

// Secrets Manager hygiene thresholds. 90 days mirrors the IAM access-key
// rotation cadence so the security story stays consistent across surfaces.
const SECRET_ROTATION_THRESHOLD_DAYS = 90;
const SECRET_INACTIVITY_THRESHOLD_DAYS = 90;

type Emitted = {
  finding: RuleFinding;
  riskScore: number;
};

export type ResourceRulesResult = {
  /** All findings produced across every rule + every resource. */
  findings: RuleFinding[];
  /** Per-resource risk score (max of any matching rule). */
  riskByResourceId: Map<string, number>;
  /** Per-resource cost score (max of any matching rule). */
  costByResourceId: Map<string, number>;
};

export function runRulesEngine(
  resources: AwsResource[],
): ResourceRulesResult {
  const findings: RuleFinding[] = [];
  const riskByResourceId = new Map<string, number>();
  const costByResourceId = new Map<string, number>();

  function trackRisk(resourceId: string, score: number) {
    const prev = riskByResourceId.get(resourceId) ?? 0;
    if (score > prev) riskByResourceId.set(resourceId, score);
  }
  function trackCost(resourceId: string, score: number) {
    const prev = costByResourceId.get(resourceId) ?? 0;
    if (score > prev) costByResourceId.set(resourceId, score);
  }

  for (const r of resources) {
    const emits: Emitted[] = [];
    emits.push(...evaluateEbs(r));
    emits.push(...evaluateS3(r));
    emits.push(...evaluateRds(r));
    emits.push(...evaluateLambda(r));
    emits.push(...evaluateEc2(r));
    emits.push(...evaluateSecurityGroup(r));
    emits.push(...evaluateIam(r));
    emits.push(...evaluateCloudTrail(r));
    emits.push(...evaluateConfig(r));
    emits.push(...evaluateKms(r));
    emits.push(...evaluateSecretsManager(r));
    emits.push(...evaluateSsmParameter(r));
    emits.push(...evaluateVpc(r));
    emits.push(...evaluateLoadBalancer(r));
    emits.push(...evaluateEcs(r));
    emits.push(...evaluateEks(r));
    emits.push(...evaluateEcr(r));
    emits.push(...evaluateDynamoDb(r));
    emits.push(...evaluateApiGateway(r));
    emits.push(...evaluateCloudFront(r));
    emits.push(...evaluateRoute53(r));
    emits.push(...evaluateReservedInstances(r));
    emits.push(...evaluateSavingsPlans(r));
    emits.push(...evaluateBudgets(r));
    emits.push(...evaluateCostOptimizationHub(r));
    emits.push(...evaluateElastiCache(r));
    emits.push(...evaluateEfs(r));
    emits.push(...evaluateFsx(r));
    emits.push(...evaluateSecurityHub(r));
    emits.push(...evaluateGuardDuty(r));
    emits.push(...evaluateInspector(r));
    emits.push(...evaluateMacie(r));
    emits.push(...evaluateCloudWatchAlarms(r));
    emits.push(...evaluateCloudWatchLogs(r));
    emits.push(...evaluateOrganizations(r));
    emits.push(...evaluateBackup(r));
    emits.push(...evaluateSqs(r));
    emits.push(...evaluateSns(r));
    emits.push(...evaluateStepFunctions(r));
    emits.push(...evaluateEventBridge(r));
    emits.push(...evaluateRedshift(r));
    emits.push(...evaluateOpenSearch(r));
    emits.push(...evaluateDocdb(r));
    emits.push(...evaluateNeptune(r));
    emits.push(...evaluateWaf(r));
    emits.push(...evaluateShield(r));
    emits.push(...evaluateNetworkFirewall(r));
    emits.push(...evaluateGlobalAccelerator(r));
    emits.push(...evaluateGlue(r));
    emits.push(...evaluateAthena(r));
    emits.push(...evaluateKinesis(r));
    emits.push(...evaluateMsk(r));
    emits.push(...evaluateEmr(r));
    emits.push(...evaluateMarketplace(r));
    emits.push(...evaluateAuroraServerlessV2(r));
    emits.push(...evaluateMissingTags(r));

    for (const e of emits) {
      findings.push(e.finding);
      const isCost = e.finding.category === "cost";
      if (isCost) trackCost(r.resourceId, e.riskScore);
      else trackRisk(r.resourceId, e.riskScore);
    }
  }

  return { findings, riskByResourceId, costByResourceId };
}

// ─────────────────────────────────────────────────────────────────
// Rule helpers
// ─────────────────────────────────────────────────────────────────

function emit(
  r: AwsResource,
  args: {
    title: string;
    description: string;
    recommendation: string;
    severity: Severity;
    category: Category;
    riskScore: number;
    estimatedMonthlySavings?: number | null;
    extraEvidence?: Record<string, unknown>;
  },
): Emitted {
  return {
    riskScore: args.riskScore,
    finding: {
      moduleId: MODULE_ID,
      title: args.title,
      description: args.description,
      recommendation: args.recommendation,
      severity: args.severity,
      category: args.category,
      resourceType: r.resourceType,
      resourceId: r.arn ?? r.resourceId,
      region: r.region,
      estimatedMonthlySavings: args.estimatedMonthlySavings ?? null,
      evidence: {
        service: r.service,
        resourceId: r.resourceId,
        name: r.name,
        ...(args.extraEvidence ?? {}),
      },
      metadata: { phase: 9, source: "rules-engine" },
    },
  };
}

function daysSince(iso: string | null | undefined): number | null {
  if (!iso) return null;
  const ms = Date.now() - Date.parse(iso);
  if (!Number.isFinite(ms) || ms < 0) return null;
  return Math.floor(ms / (24 * 60 * 60 * 1000));
}

// ─────────────────────────────────────────────────────────────────
// Per-service rules
// ─────────────────────────────────────────────────────────────────

function evaluateEbs(r: AwsResource): Emitted[] {
  if (r.service !== "ebs" || r.resourceType !== "volume") return [];
  const md = r.metadata ?? {};
  const attached = md.attached === true;
  if (attached) return [];

  const sizeGiB = typeof md.sizeGiB === "number" ? md.sizeGiB : 0;
  // gp3 is ~$0.08/GB/mo. Use that as the savings estimate floor.
  const monthlySavings = Math.round(sizeGiB * 0.08);
  const age = daysSince(typeof md.createdAt === "string" ? md.createdAt : null);
  const isOld = age != null && age >= STALE_VOLUME_DAYS;

  if (isOld) {
    return [
      emit(r, {
        title: `Unattached EBS volume older than ${STALE_VOLUME_DAYS}d`,
        description: `${sizeGiB} GiB ${md.volumeType ?? ""} volume detached for ${age} days. AWS still bills it monthly.`,
        recommendation: "Snapshot and delete, or re-attach if recoverable.",
        severity: "medium",
        category: "cost",
        riskScore: 55,
        estimatedMonthlySavings: monthlySavings,
        extraEvidence: { ageDays: age, sizeGiB },
      }),
    ];
  }
  return [
    emit(r, {
      title: "Unattached EBS volume",
      description: `${sizeGiB} GiB ${md.volumeType ?? ""} volume is detached.`,
      recommendation: "Confirm it's safe to delete, then snapshot + delete.",
      severity: "low",
      category: "cost",
      riskScore: 30,
      estimatedMonthlySavings: monthlySavings,
      extraEvidence: { ageDays: age, sizeGiB },
    }),
  ];
}

function evaluateS3(r: AwsResource): Emitted[] {
  if (r.service !== "s3" || r.resourceType !== "bucket") return [];
  const md = r.metadata ?? {};
  const emits: Emitted[] = [];
  if (md.isPublic === true) {
    emits.push(
      emit(r, {
        title: "S3 bucket has a public policy",
        description: `${r.name ?? r.resourceId} is exposed via its bucket policy.`,
        recommendation:
          "Tighten the bucket policy and enable Block Public Access on the bucket and account.",
        severity: "critical",
        category: "security",
        riskScore: 95,
      }),
    );
  } else if (md.isAclPublic === true) {
    emits.push(
      emit(r, {
        title: "S3 bucket has a public ACL",
        description: `${r.name ?? r.resourceId} grants AllUsers or AuthenticatedUsers via ACL.`,
        recommendation: "Replace the ACL with bucket policy + Block Public Access.",
        severity: "high",
        category: "security",
        riskScore: 85,
      }),
    );
  } else if (md.hasPublicAccessBlock === false) {
    emits.push(
      emit(r, {
        title: "S3 bucket missing Block Public Access",
        description: `${r.name ?? r.resourceId} doesn't enforce account-level Block Public Access.`,
        recommendation:
          "Enable all four Block Public Access settings on the bucket and the account.",
        severity: "medium",
        category: "security",
        riskScore: 50,
      }),
    );
  }
  if (md.hasLifecyclePolicy === false) {
    emits.push(
      emit(r, {
        title: "S3 bucket has no lifecycle policy",
        description:
          "Objects accumulate on STANDARD storage with no tiering or expiration.",
        recommendation:
          "Add a lifecycle rule: STANDARD → STANDARD_IA at 30d, GLACIER_IR at 90d, or expire stale prefixes.",
        severity: "low",
        category: "cost",
        riskScore: 25,
      }),
    );
  }
  return emits;
}

function evaluateRds(r: AwsResource): Emitted[] {
  if (r.service !== "rds" || r.resourceType !== "instance") return [];
  const md = r.metadata ?? {};
  const emits: Emitted[] = [];
  if (md.publiclyAccessible === true) {
    emits.push(
      emit(r, {
        title: "RDS instance is publicly accessible",
        description: `${r.name ?? r.resourceId} accepts connections from the public internet.`,
        recommendation:
          "Set publicly accessible to false and place the instance in a private subnet.",
        severity: "critical",
        category: "security",
        riskScore: 90,
      }),
    );
  }
  if (md.deletionProtection === false) {
    emits.push(
      emit(r, {
        title: "RDS deletion protection disabled",
        description: `${r.name ?? r.resourceId} can be deleted without confirmation.`,
        recommendation: "Enable deletion protection on production-class databases.",
        severity: "high",
        category: "reliability",
        riskScore: 70,
      }),
    );
  }
  if (md.storageEncrypted === false) {
    emits.push(
      emit(r, {
        title: "RDS storage is not encrypted",
        description: `${r.name ?? r.resourceId} stores data at rest unencrypted.`,
        recommendation:
          "Encryption at rest must be enabled on RDS creation — restore from a snapshot with encryption.",
        severity: "high",
        category: "security",
        riskScore: 80,
      }),
    );
  }
  return emits;
}

function evaluateLambda(r: AwsResource): Emitted[] {
  if (r.service !== "lambda") return [];
  const md = r.metadata ?? {};
  const runtime = typeof md.runtime === "string" ? md.runtime : "";
  if (OLD_LAMBDA_RUNTIMES.has(runtime)) {
    return [
      emit(r, {
        title: `Lambda using deprecated runtime ${runtime}`,
        description: `${r.name ?? r.resourceId} runs on an AWS-deprecated runtime. New updates aren't applied.`,
        recommendation: "Migrate to the latest supported runtime for the same language.",
        severity: "medium",
        category: "compliance",
        riskScore: 60,
        extraEvidence: { runtime },
      }),
    ];
  }
  return [];
}

function evaluateEc2(r: AwsResource): Emitted[] {
  if (r.service !== "ec2" || r.resourceType !== "instance") return [];
  const md = r.metadata ?? {};
  const publicIp = md.publicIp;
  const state = md.state;
  if (publicIp && state === "running") {
    return [
      emit(r, {
        title: "EC2 instance has a public IP",
        description: `${r.name ?? r.resourceId} is reachable directly from the internet.`,
        recommendation:
          "Move behind an ALB/NLB or remove the public IP if direct exposure isn't needed.",
        severity: "medium",
        category: "security",
        riskScore: 55,
        extraEvidence: { publicIp },
      }),
    ];
  }
  return [];
}

function evaluateSecurityGroup(
  r: AwsResource,
): Emitted[] {
  if (r.service !== "security-group") return [];
  const md = r.metadata ?? {};
  const openIngress = Array.isArray(md.openIngress) ? md.openIngress : [];
  if (openIngress.length === 0) return [];

  const out: Emitted[] = [];
  for (const rule of openIngress as Array<{
    protocol: string;
    fromPort: number | null;
    toPort: number | null;
    cidr: string;
  }>) {
    const port = rule.fromPort;
    if (port === 22) {
      out.push(
        emit(r, {
          title: "Security group opens SSH (22) to the world",
          description: `${r.name ?? r.resourceId} allows tcp/22 from 0.0.0.0/0.`,
          recommendation:
            "Restrict to bastion / corp CIDR, or use SSM Session Manager and remove the rule.",
          severity: "critical",
          category: "security",
          riskScore: 95,
          extraEvidence: { rule },
        }),
      );
    } else if (port === 3389) {
      out.push(
        emit(r, {
          title: "Security group opens RDP (3389) to the world",
          description: `${r.name ?? r.resourceId} allows tcp/3389 from 0.0.0.0/0.`,
          recommendation: "Restrict to bastion / corp CIDR or remove the rule.",
          severity: "critical",
          category: "security",
          riskScore: 95,
          extraEvidence: { rule },
        }),
      );
    } else if (port === 3306 || port === 5432 || port === 27017 || port === 6379) {
      out.push(
        emit(r, {
          title: `Database port ${port} open to the world`,
          description: `${r.name ?? r.resourceId} allows tcp/${port} from 0.0.0.0/0.`,
          recommendation: "Restrict to application security groups inside the VPC.",
          severity: "high",
          category: "security",
          riskScore: 80,
          extraEvidence: { rule },
        }),
      );
    }
  }
  return out;
}

// ─────────────────────────────────────────────────────────────────
// IAM rules (Phase 20 — service expansion)
//
// Operates on the metadata shape produced by services/aws/inventory/iam-scanner.ts.
// We deliberately skip service-linked roles (path /aws-service-role/) — those
// are AWS-managed, customers can't modify them, and including them creates
// hundreds of false-positive "admin-grade" findings on accounts with heavy
// AWS service usage.
// ─────────────────────────────────────────────────────────────────

type AccessKeyMetadata = {
  accessKeyId: string;
  status: "Active" | "Inactive" | "Unknown";
  createdAt: string | null;
  lastUsedAt: string | null;
};

function evaluateIam(r: AwsResource): Emitted[] {
  if (r.service !== "iam") return [];
  const md = r.metadata ?? {};
  if (r.resourceType === "user") return evaluateIamUser(r, md);
  if (r.resourceType === "role") return evaluateIamRole(r, md);
  return [];
}

function evaluateIamUser(
  r: AwsResource,
  md: Record<string, unknown>,
): Emitted[] {
  const out: Emitted[] = [];

  // Admin-grade managed policy attached directly to a user. Best-practice
  // says permissions ride on groups + roles, never on users — so any
  // direct admin attachment is worth flagging at high severity.
  if (md.hasAdminGradeAttached === true) {
    const attached = Array.isArray(md.attachedPolicyArns)
      ? (md.attachedPolicyArns as string[])
      : [];
    out.push(
      emit(r, {
        title: "IAM user has admin-grade managed policy attached directly",
        description: `${r.name ?? r.resourceId} has ${attached.find((a) => ADMIN_GRADE_POLICY_ARNS.has(a)) ?? "an admin policy"} attached. Direct user attachment is a privilege-management anti-pattern.`,
        recommendation:
          "Move the user into a group with the policy attached at the group level, or replace with role-based access via Identity Center.",
        severity: "high",
        category: "security",
        riskScore: 80,
        extraEvidence: { attachedPolicyArns: attached },
      }),
    );
  }

  // Inline policies on a user — usually a sign of ad-hoc permission
  // grants that bypass the policy-attachment review path.
  const inlinePolicyNames = Array.isArray(md.inlinePolicyNames)
    ? (md.inlinePolicyNames as string[])
    : [];
  if (inlinePolicyNames.length > 0) {
    out.push(
      emit(r, {
        title: "IAM user has inline policies",
        description: `${r.name ?? r.resourceId} carries ${inlinePolicyNames.length} inline polic${inlinePolicyNames.length === 1 ? "y" : "ies"}: ${inlinePolicyNames.join(", ")}. Inline policies bypass the managed-policy review surface.`,
        recommendation:
          "Promote each inline policy to a managed policy attached at the group level, or remove if unused.",
        severity: "medium",
        category: "security",
        riskScore: 50,
        extraEvidence: { inlinePolicyNames },
      }),
    );
  }

  // No MFA on a console-using user. We approximate "console-using" by
  // presence of a password (passwordLastUsedAt non-null) — programmatic-only
  // users typically don't have a console password set.
  const hasPassword = typeof md.passwordLastUsedAt === "string";
  if (hasPassword && md.mfaEnabled === false) {
    out.push(
      emit(r, {
        title: "IAM user has console access without MFA",
        description: `${r.name ?? r.resourceId} can sign in to the AWS console but no MFA device is enrolled.`,
        recommendation:
          "Enforce MFA via an IAM policy condition (aws:MultiFactorAuthPresent) or migrate to Identity Center with mandatory MFA.",
        severity: "high",
        category: "security",
        riskScore: 80,
      }),
    );
  }

  // Access-key hygiene: old (created > 90d ago) and unused (lastUsed
  // > 90d ago, or never used). We emit one finding per offending key
  // so the dashboard can attribute the issue to the specific credential.
  const keys: AccessKeyMetadata[] = Array.isArray(md.accessKeys)
    ? (md.accessKeys as AccessKeyMetadata[])
    : [];
  for (const k of keys) {
    if (k.status !== "Active") continue;
    const ageDays = daysSince(k.createdAt);
    const inactiveDays = daysSince(k.lastUsedAt);
    const isOld =
      ageDays != null && ageDays >= ACCESS_KEY_AGE_THRESHOLD_DAYS;
    const neverUsed = k.lastUsedAt == null;
    const isInactive =
      neverUsed ||
      (inactiveDays != null &&
        inactiveDays >= ACCESS_KEY_INACTIVITY_THRESHOLD_DAYS);

    if (isOld && isInactive) {
      out.push(
        emit(r, {
          title: `Stale + unused access key on ${r.name ?? r.resourceId}`,
          description: `Access key ${k.accessKeyId} is ${ageDays}d old and has not been used in ${neverUsed ? "ever" : `${inactiveDays}d`}.`,
          recommendation:
            "Deactivate the key in the IAM console, monitor for breakage for 7 days, then delete it.",
          severity: "high",
          category: "security",
          riskScore: 80,
          extraEvidence: {
            accessKeyId: k.accessKeyId,
            ageDays,
            inactiveDays,
            neverUsed,
          },
        }),
      );
      continue;
    }
    if (isOld) {
      out.push(
        emit(r, {
          title: `Access key older than ${ACCESS_KEY_AGE_THRESHOLD_DAYS}d on ${r.name ?? r.resourceId}`,
          description: `Access key ${k.accessKeyId} is ${ageDays}d old. Rotate active credentials regularly.`,
          recommendation:
            "Generate a new key, roll callers to it, then deactivate and delete the old one.",
          severity: "medium",
          category: "security",
          riskScore: 60,
          extraEvidence: { accessKeyId: k.accessKeyId, ageDays },
        }),
      );
      continue;
    }
    if (isInactive) {
      out.push(
        emit(r, {
          title: `Unused access key on ${r.name ?? r.resourceId}`,
          description: `Access key ${k.accessKeyId} has not been used ${neverUsed ? "since creation" : `for ${inactiveDays}d`}.`,
          recommendation:
            "Deactivate the key, monitor for breakage, then delete.",
          severity: "medium",
          category: "security",
          riskScore: 55,
          extraEvidence: {
            accessKeyId: k.accessKeyId,
            inactiveDays,
            neverUsed,
          },
        }),
      );
    }
  }

  return out;
}

function evaluateIamRole(
  r: AwsResource,
  md: Record<string, unknown>,
): Emitted[] {
  // Skip AWS service-linked roles. Customers can't change them and they
  // routinely carry permissions that match our rules — pure noise.
  if (md.isServiceLinked === true) return [];

  const out: Emitted[] = [];
  const principals = Array.isArray(md.trustPrincipals)
    ? (md.trustPrincipals as string[])
    : [];

  // Trust-policy wildcard — anyone in the world can AssumeRole. This is
  // the single most dangerous IAM misconfiguration after exposed root keys.
  if (md.trustAllowsAnyone === true) {
    out.push(
      emit(r, {
        title: "IAM role trusts \"Principal: *\"",
        description: `${r.name ?? r.resourceId} can be assumed by any principal, anywhere. Combined with even modest permissions this is a complete account compromise.`,
        recommendation:
          "Replace the wildcard principal with the specific AWS account / role / service that needs AssumeRole.",
        severity: "critical",
        category: "security",
        riskScore: 100,
        extraEvidence: { trustPrincipals: principals },
      }),
    );
  } else if (md.trustAllowsExternalAccount === true) {
    // Cross-account trust isn't inherently wrong (Trueno itself relies on
    // it!) but it's worth surfacing so customers can spot AssumeRole
    // grants they don't remember authorizing.
    out.push(
      emit(r, {
        title: "IAM role assumable from an external AWS account",
        description: `${r.name ?? r.resourceId}'s trust policy grants AssumeRole to a principal in another AWS account.`,
        recommendation:
          "Confirm the external account is intentional. If so, ensure the trust policy uses an sts:ExternalId condition to prevent confused-deputy attacks.",
        severity: "medium",
        category: "security",
        riskScore: 55,
        extraEvidence: { trustPrincipals: principals },
      }),
    );
  }

  // Admin-grade managed policy on a role. Less alarming than on a user
  // (roles are the right home for elevated permissions) but still
  // worth tracking — emit at medium so dashboards don't drown in it.
  if (md.hasAdminGradeAttached === true) {
    const attached = Array.isArray(md.attachedPolicyArns)
      ? (md.attachedPolicyArns as string[])
      : [];
    out.push(
      emit(r, {
        title: "IAM role has admin-grade managed policy",
        description: `${r.name ?? r.resourceId} has ${attached.find((a) => ADMIN_GRADE_POLICY_ARNS.has(a)) ?? "an admin policy"} attached.`,
        recommendation:
          "Audit which workloads assume this role. Replace AdministratorAccess with the narrowest set of service-specific managed policies that satisfies the role's actual job.",
        severity: "medium",
        category: "security",
        riskScore: 60,
        extraEvidence: { attachedPolicyArns: attached },
      }),
    );
  }

  return out;
}

/** Subset duplicated from iam-scanner.ts so rules-engine doesn't import it. */
const ADMIN_GRADE_POLICY_ARNS = new Set([
  "arn:aws:iam::aws:policy/AdministratorAccess",
  "arn:aws:iam::aws:policy/IAMFullAccess",
  "arn:aws:iam::aws:policy/PowerUserAccess",
]);

// ─────────────────────────────────────────────────────────────────
// CloudTrail rules (Phase 20.2 — service expansion)
//
// Per-trail rules fire from runRulesEngine; the account-wide
// "no multi-region trail anywhere" rule fires from runAggregateRules below.
// ─────────────────────────────────────────────────────────────────

function evaluateCloudTrail(r: AwsResource): Emitted[] {
  if (r.service !== "cloudtrail" || r.resourceType !== "trail") return [];
  const md = r.metadata ?? {};
  const out: Emitted[] = [];

  // The single most important CloudTrail finding: a configured trail that
  // isn't actually recording. Customers usually think they have coverage
  // until something breaks.
  if (md.isLogging === false) {
    out.push(
      emit(r, {
        title: "CloudTrail trail is not logging",
        description: `${r.name ?? r.resourceId} exists but has IsLogging=false — no API activity is being captured.`,
        recommendation:
          "Click \"Start logging\" in the CloudTrail console or run aws cloudtrail start-logging --name <trail>.",
        severity: "high",
        category: "compliance",
        riskScore: 80,
      }),
    );
  }

  // A trail that records only the home region misses every API call made
  // in every other region. After multi-region was added to AWS in 2015
  // there's basically no reason to keep a single-region trail.
  if (md.isMultiRegion === false) {
    out.push(
      emit(r, {
        title: "CloudTrail trail is single-region only",
        description: `${r.name ?? r.resourceId} only captures API activity in its home region. Activity in every other region goes unrecorded.`,
        recommendation:
          "Edit the trail and enable \"Apply trail to all regions,\" or create a new multi-region trail and disable this one.",
        severity: "medium",
        category: "compliance",
        riskScore: 65,
      }),
    );
  }

  // Log-file validation produces a digest file hourly that lets you prove
  // log integrity if an auditor asks. Cheap to enable, big trust signal
  // when on.
  if (md.logFileValidationEnabled === false) {
    out.push(
      emit(r, {
        title: "CloudTrail log file validation disabled",
        description: `${r.name ?? r.resourceId} doesn't generate the hourly digest file used to detect tampering.`,
        recommendation:
          "Enable log file validation on the trail — it adds the digest file at no extra cost.",
        severity: "medium",
        category: "compliance",
        riskScore: 50,
      }),
    );
  }

  // KMS-encrypted CloudTrail logs are a SOC 2 / PCI control. Without it
  // logs are still encrypted at rest by S3 SSE-S3, but you don't get the
  // KMS audit trail or fine-grained key access control.
  if (md.isEncrypted === false) {
    out.push(
      emit(r, {
        title: "CloudTrail logs not KMS-encrypted",
        description: `${r.name ?? r.resourceId} stores logs without a customer-managed KMS key.`,
        recommendation:
          "Attach a customer-managed KMS key to the trail to satisfy SOC 2 / PCI control requirements and enable per-key audit logging.",
        severity: "medium",
        category: "security",
        riskScore: 55,
      }),
    );
  }

  // CloudWatch Logs integration is what powers alerting on CloudTrail
  // events. Without it, ChatOps / SIEM hookups are much harder.
  if (md.hasCloudWatchLogs === false) {
    out.push(
      emit(r, {
        title: "CloudTrail not delivering to CloudWatch Logs",
        description: `${r.name ?? r.resourceId} doesn't stream events to CloudWatch Logs, so metric filters and alarms can't be built on it.`,
        recommendation:
          "Wire the trail to a CloudWatch Logs group so alarms can fire on sensitive API calls (root usage, IAM changes, security-group edits).",
        severity: "low",
        category: "observability",
        riskScore: 35,
      }),
    );
  }

  return out;
}

// ─────────────────────────────────────────────────────────────────
// AWS Config rules
//
// Per-region rules fire here. The account-wide "no recorder in any region"
// rule fires from runAggregateRules.
// ─────────────────────────────────────────────────────────────────

function evaluateConfig(r: AwsResource): Emitted[] {
  if (r.service !== "config") return [];
  const md = r.metadata ?? {};

  if (r.resourceType === "recorder") {
    const out: Emitted[] = [];
    if (md.isRecording === false) {
      out.push(
        emit(r, {
          title: "Config recorder exists but is stopped",
          description: `${r.name ?? r.resourceId} is configured but not actively recording resource changes. Whatever it would have captured is being missed.`,
          recommendation:
            "Start the recorder in the Config console or run aws configservice start-configuration-recorder --configuration-recorder-name <name>.",
          severity: "high",
          category: "compliance",
          riskScore: 75,
        }),
      );
    }
    if (md.hasPairedChannel === false) {
      out.push(
        emit(r, {
          title: "Config recorder has no delivery channel",
          description: `${r.name ?? r.resourceId} can't ship its configuration history anywhere — Config needs a delivery channel paired with the recorder for data to actually persist.`,
          recommendation:
            "Create a delivery channel pointing at an S3 bucket (and optionally an SNS topic) so the recorder's output is durable.",
          severity: "high",
          category: "compliance",
          riskScore: 70,
        }),
      );
    }
    return out;
  }

  // No per-resource rules on delivery-channel or rule today — both feed
  // the inventory page but aren't independently actionable.
  return [];
}

// ─────────────────────────────────────────────────────────────────
// Aggregate rules (Phase 20.2)
//
// Run once per scan with the FULL discovered-resource set + the list of
// regions scanned. Used for "is the account missing X across every
// region?" questions that a per-resource rule can't answer because no
// resource exists in the first place.
//
// Synthetic resourceId pattern: `account-state:<account12>:<service>` so
// repeated scans on the same account update the same row instead of
// inserting a new finding every run.
// ─────────────────────────────────────────────────────────────────

export type AggregateRulesInput = {
  resources: AwsResource[];
  /** Regions the scan actually covered. Used by "no X in any region" rules. */
  regions: string[];
  /** 12-digit AWS account id — used in the synthetic resource id. */
  awsAccount12: string;
};

export function runAggregateRules(
  input: AggregateRulesInput,
): RuleFinding[] {
  const findings: RuleFinding[] = [];

  // ── CloudTrail: account-wide check that at least one trail somewhere
  //    in the account is both multi-region AND actively logging.
  const trails = input.resources.filter(
    (r) => r.service === "cloudtrail" && r.resourceType === "trail",
  );
  const hasHealthyMultiRegionTrail = trails.some(
    (t) =>
      (t.metadata?.isMultiRegion as boolean | undefined) === true &&
      (t.metadata?.isLogging as boolean | undefined) === true,
  );
  if (!hasHealthyMultiRegionTrail) {
    findings.push(
      buildAggregateFinding({
        awsAccount12: input.awsAccount12,
        service: "cloudtrail",
        resourceType: "account-state",
        suffix: "no-multi-region-trail",
        title: "No multi-region CloudTrail trail is recording",
        description:
          trails.length === 0
            ? "This AWS account has no CloudTrail trails configured. API activity across every region is going unrecorded — there is no audit trail of who did what."
            : `This AWS account has ${trails.length} CloudTrail trail${trails.length === 1 ? "" : "s"}, but none is both multi-region AND actively logging. Activity in regions without a healthy trail is invisible.`,
        recommendation:
          "Create or activate a multi-region trail in any region. Enable log file validation and ship to a dedicated S3 bucket + CloudWatch Logs group.",
        severity: "critical",
        category: "compliance",
      }),
    );
  }

  // ── Config: account-wide check that AT LEAST ONE region has a
  //    recorder that's actively recording. Stronger versions of this
  //    rule (e.g. "every region must be covered") are noisy for accounts
  //    that genuinely use only a couple of regions, so we only flag the
  //    "Config not enabled anywhere" case here.
  const recorders = input.resources.filter(
    (r) => r.service === "config" && r.resourceType === "recorder",
  );
  const hasAnyActiveRecorder = recorders.some(
    (r) => (r.metadata?.isRecording as boolean | undefined) === true,
  );
  if (!hasAnyActiveRecorder) {
    findings.push(
      buildAggregateFinding({
        awsAccount12: input.awsAccount12,
        service: "config",
        resourceType: "account-state",
        suffix: "not-enabled-anywhere",
        title: "AWS Config is not enabled in any region",
        description:
          recorders.length === 0
            ? "This account has no AWS Config recorder in any scanned region. Resource-change history isn't being captured — drift detection, conformance packs, and most compliance frameworks rely on Config being on."
            : `Config recorders exist (${recorders.length}) but none is actively recording. Whatever they were configured to track is being missed.`,
        recommendation:
          "Enable AWS Config in at least one primary region. For a multi-region account, enable it everywhere infrastructure runs.",
        severity: "high",
        category: "compliance",
      }),
    );
  }

  // ── Budgets: account-wide "no budgets configured" check (Phase 20.8).
  //    Customers who skip Budgets are choosing to fly blind on spend; the
  //    free tier covers two budgets, so there's no reason not to have at
  //    least one.
  const budgets = input.resources.filter(
    (r) => r.service === "budgets" && r.resourceType === "budget",
  );
  if (budgets.length === 0) {
    findings.push(
      buildAggregateFinding({
        awsAccount12: input.awsAccount12,
        service: "budgets",
        resourceType: "account-state",
        suffix: "no-budgets-configured",
        title: "No AWS budgets configured",
        description:
          "This account has zero budgets. There's no cost guardrail and no automated alerting on spend anomalies. The first two budgets are free.",
        recommendation:
          "Create at least one monthly budget at your expected spend ceiling with an email subscriber for the threshold notification. AWS Budgets is in the Billing console under \"Budgets.\"",
        severity: "medium",
        category: "cost",
      }),
    );
  }

  // ── Savings Plans: account-wide low utilization. The utilization
  //    rollup is shared across every SP resource (the scanner stamps it
  //    on each), so we only need to look at the first one.
  const sps = input.resources.filter(
    (r) => r.service === "savings-plans" && r.resourceType === "savings-plan",
  );
  if (sps.length > 0) {
    const firstSp = sps[0];
    const utilPct =
      typeof firstSp.metadata?.accountUtilizationPct === "number"
        ? (firstSp.metadata.accountUtilizationPct as number)
        : null;
    if (utilPct != null && utilPct < SAVINGS_PLAN_UTILIZATION_FLOOR) {
      const unused =
        typeof firstSp.metadata?.accountUnusedCommitment === "number"
          ? (firstSp.metadata.accountUnusedCommitment as number)
          : null;
      findings.push(
        buildAggregateFinding({
          awsAccount12: input.awsAccount12,
          service: "savings-plans",
          resourceType: "account-state",
          suffix: "low-utilization",
          title: `Savings Plans utilization is ${utilPct.toFixed(1)}%`,
          description: `Account-wide Savings Plans utilization over the last 30 days is ${utilPct.toFixed(1)}%, below the ${SAVINGS_PLAN_UTILIZATION_FLOOR}% threshold. Unused commitment for the period: ~$${unused != null ? unused.toFixed(0) : "?"}.`,
          recommendation:
            "Audit which Savings Plans aren't being consumed. Either right-size compute to match the commitment, or — for Compute Savings Plans — wait out the term and don't renew at the same level.",
          severity: utilPct < 50 ? "high" : "medium",
          category: "cost",
        }),
      );
    }
  }

  return findings;
}

function buildAggregateFinding(args: {
  awsAccount12: string;
  service: string;
  resourceType: string;
  suffix: string;
  title: string;
  description: string;
  recommendation: string;
  severity: Severity;
  category: Category;
}): RuleFinding {
  // Synthetic resourceId: stable per (account, service, suffix) so the
  // finding upserts cleanly across repeated scans instead of stacking up.
  const resourceId = `aws-rules:account-state:${args.awsAccount12}:${args.service}/${args.suffix}`;
  return {
    moduleId: MODULE_ID,
    title: args.title,
    description: args.description,
    recommendation: args.recommendation,
    severity: args.severity,
    category: args.category,
    resourceType: args.resourceType,
    resourceId,
    region: null,
    estimatedMonthlySavings: null,
    evidence: { service: args.service, kind: "account-state", suffix: args.suffix },
    metadata: { phase: 20, source: "aggregate-rules" },
  };
}

// ─────────────────────────────────────────────────────────────────
// KMS rules (Phase 20.3)
//
// Only fires on customer-managed keys — the scanner filters out AWS-managed
// keys before emitting resources, so we don't have to re-check that here.
// ─────────────────────────────────────────────────────────────────

function evaluateKms(r: AwsResource): Emitted[] {
  if (r.service !== "kms" || r.resourceType !== "key") return [];
  const md = r.metadata ?? {};
  const out: Emitted[] = [];

  // Wildcard Principal on a customer-managed KMS key. The KMS default
  // policy grants Action: * to the OWNING account's root — that's
  // expected and the scanner only sets allowsAnyone when Principal: "*"
  // literally appears. So this rule, if it fires, is genuinely scary:
  // anyone in the world could call kms:Decrypt against the key.
  if (md.policyAllowsAnyone === true) {
    out.push(
      emit(r, {
        title: "KMS key policy allows \"Principal: *\"",
        description: `${r.name ?? r.resourceId} has at least one Allow statement granting access to any principal. Any data this key has protected may already be compromised.`,
        recommendation:
          "Replace the wildcard principal with specific AWS account / role / service ARNs. Rotate every secret/material that was protected by this key.",
        severity: "critical",
        category: "security",
        riskScore: 100,
      }),
    );
  }

  // Cross-account access via a wildcard action is the second-most
  // dangerous KMS misconfiguration — kms:* in the hands of a third
  // party is effectively co-ownership of the key.
  if (md.policyWildcardActionOnExternal === true) {
    const externalAccounts = Array.isArray(md.policyExternalAccounts)
      ? (md.policyExternalAccounts as string[])
      : [];
    out.push(
      emit(r, {
        title: "KMS key grants kms:* to an external AWS account",
        description: `${r.name ?? r.resourceId} grants wildcard KMS actions to ${externalAccounts.length === 0 ? "an external account" : `external account${externalAccounts.length === 1 ? "" : "s"} ${externalAccounts.join(", ")}`}. Wildcard action on a non-self principal is effectively co-ownership of the key.`,
        recommendation:
          "Constrain the external principal's allowed actions to the minimum required (typically kms:Decrypt, kms:GenerateDataKey, kms:DescribeKey).",
        severity: "high",
        category: "security",
        riskScore: 85,
        extraEvidence: { externalAccounts },
      }),
    );
  }

  // Rotation is only applicable to symmetric encryption keys; the
  // scanner sets rotationApplicable === false for asymmetric keys and
  // we skip the rule entirely for those.
  if (md.rotationApplicable === true && md.rotationEnabled === false) {
    out.push(
      emit(r, {
        title: "KMS key has automatic rotation disabled",
        description: `${r.name ?? r.resourceId} is a symmetric customer-managed key without yearly rotation. AWS does the rotation for free if you enable it.`,
        recommendation:
          "Enable automatic rotation in the KMS console — there is no application impact; AWS keeps backing keys for previous years so old ciphertext stays decryptable.",
        severity: "medium",
        category: "security",
        riskScore: 55,
      }),
    );
  }

  // Disabled keys keep billing ($1/mo each) but can't decrypt anything.
  // Almost always either a) scheduled-for-deletion key that the customer
  // forgot to finish off, or b) unused dev artifact. Either way it's
  // cost waste worth flagging.
  if (md.isDisabled === true) {
    out.push(
      emit(r, {
        title: "KMS key is disabled but still billing",
        description: `${r.name ?? r.resourceId} is in the Disabled state. Disabled keys still cost \$1/mo and can't decrypt anything.`,
        recommendation:
          "If the key is no longer needed, schedule deletion (KMS requires a 7-30d waiting window for safety). If it's needed, re-enable it.",
        severity: "low",
        category: "cost",
        riskScore: 25,
        estimatedMonthlySavings: 1,
      }),
    );
  }

  return out;
}

// ─────────────────────────────────────────────────────────────────
// Secrets Manager rules
// ─────────────────────────────────────────────────────────────────

function evaluateSecretsManager(
  r: AwsResource,
): Emitted[] {
  if (r.service !== "secrets-manager" || r.resourceType !== "secret") return [];
  const md = r.metadata ?? {};
  const out: Emitted[] = [];

  // Skip deleted-pending secrets — they're already on a tombstone clock.
  if (typeof md.deletedAt === "string") return [];

  // Rotation never enabled. Secrets Manager bills $0.40 per active
  // secret — turning on rotation is the primary reason a security team
  // chose this service over plain SSM.
  if (md.rotationEnabled === false) {
    const lastChanged = typeof md.lastChangedAt === "string" ? md.lastChangedAt : null;
    const age = daysSince(lastChanged);
    const isStale = age != null && age >= SECRET_ROTATION_THRESHOLD_DAYS;
    out.push(
      emit(r, {
        title: isStale
          ? `Secret unrotated for ${age}+ days`
          : "Secret has no rotation configured",
        description:
          `${r.name ?? r.resourceId} doesn't have automatic rotation enabled. ${isStale ? `It has not been changed in ${age} days.` : ""}`.trim(),
        recommendation:
          "Attach a rotation Lambda (Secrets Manager ships ready-made ones for RDS/Redshift/DocDB) or rotate manually on a schedule.",
        severity: isStale ? "high" : "medium",
        category: "security",
        riskScore: isStale ? 75 : 55,
        extraEvidence: { ageDays: age, rotationEnabled: false },
      }),
    );
  }

  // Stale secret — not accessed in a long time. Either dead config or
  // a candidate for revocation. Note: LastAccessedDate updates only
  // once per day, so we don't fire below 90d.
  const lastAccessed = typeof md.lastAccessedAt === "string" ? md.lastAccessedAt : null;
  const inactiveDays = daysSince(lastAccessed);
  const neverAccessed = !lastAccessed;
  if (
    neverAccessed ||
    (inactiveDays != null && inactiveDays >= SECRET_INACTIVITY_THRESHOLD_DAYS)
  ) {
    out.push(
      emit(r, {
        title: neverAccessed
          ? "Secret has never been accessed"
          : `Secret unused for ${inactiveDays}+ days`,
        description: `${r.name ?? r.resourceId} ${neverAccessed ? "has no recorded reads" : `hasn't been accessed in ${inactiveDays} days`}. Stale secrets are credential-exposure risk plus monthly waste.`,
        recommendation:
          "Confirm no workload depends on this secret, then revoke the underlying credential and delete the secret (with a recovery window in case something does still need it).",
        severity: "medium",
        category: "security",
        riskScore: 50,
        estimatedMonthlySavings: 0.4,
        extraEvidence: { inactiveDays, neverAccessed },
      }),
    );
  }

  return out;
}

// ─────────────────────────────────────────────────────────────────
// SSM Parameter Store rules
//
// We can only inspect parameter NAMES (not values), so the rule pool
// here is intentionally narrow — flag plaintext String parameters whose
// name strongly suggests they should be SecureString. We don't try to
// flag stale parameters (DescribeParameters doesn't expose a
// last-accessed timestamp, only last-modified).
// ─────────────────────────────────────────────────────────────────

function evaluateSsmParameter(
  r: AwsResource,
): Emitted[] {
  if (r.service !== "ssm-parameter" || r.resourceType !== "parameter") return [];
  const md = r.metadata ?? {};
  const isSecure = md.isSecureString === true;
  const looksSensitive = md.looksSensitive === true;
  if (!looksSensitive || isSecure) return [];
  return [
    emit(r, {
      title: `Sensitive-named SSM parameter stored as plaintext`,
      description: `${r.name ?? r.resourceId} is type ${md.type ?? "String"} but the name suggests it holds a secret. SSM stores String parameters in plaintext — anyone with ssm:GetParameter can read them.`,
      recommendation:
        "Change the type to SecureString (requires recreating the parameter) and rotate the underlying value. Or migrate to Secrets Manager if you need rotation.",
      severity: "high",
      category: "security",
      riskScore: 75,
      extraEvidence: { parameterType: md.type ?? null },
    }),
  ];
}

// ─────────────────────────────────────────────────────────────────
// VPC core networking rules (Phase 20.4)
// ─────────────────────────────────────────────────────────────────

function evaluateVpc(r: AwsResource): Emitted[] {
  if (r.service !== "vpc") return [];
  const md = r.metadata ?? {};
  const out: Emitted[] = [];

  // Subnet exposure — flag any subnet whose route table includes a
  // 0.0.0.0/0 -> igw-* route. These are "public" subnets by
  // construction. Auto-assign-public-IP is a secondary risk multiplier.
  if (r.resourceType === "subnet" && md.isPublic === true) {
    const autoAssign = md.autoAssignPublicIp === true;
    out.push(
      emit(r, {
        title: autoAssign
          ? "Public subnet auto-assigns public IPs to launched instances"
          : "Subnet has an internet gateway route",
        description: autoAssign
          ? `${r.name ?? r.resourceId} routes to ${md.internetGatewayId ?? "an IGW"} and auto-assigns public IPs — anything launched here lands directly on the internet.`
          : `${r.name ?? r.resourceId} routes to ${md.internetGatewayId ?? "an IGW"}. Any resource attached with a public IP becomes internet-reachable.`,
        recommendation:
          "Confirm this subnet is intentionally public (load balancers, NAT gateway, bastion). If not, drop the 0.0.0.0/0 route to make it private.",
        severity: autoAssign ? "high" : "medium",
        category: "security",
        riskScore: autoAssign ? 70 : 50,
        extraEvidence: {
          internetGatewayId: md.internetGatewayId ?? null,
          autoAssignPublicIp: autoAssign,
        },
      }),
    );
  }

  // Internet gateway not attached to any VPC. Costs nothing directly,
  // but unattached IGWs are usually leftover from teardowns the customer
  // forgot to finish — clean up for hygiene.
  if (r.resourceType === "internet-gateway" && md.isAttached === false) {
    out.push(
      emit(r, {
        title: "Internet gateway not attached to any VPC",
        description: `${r.name ?? r.resourceId} exists but isn't attached to a VPC. Likely leftover from a deleted VPC.`,
        recommendation: "Delete the internet gateway if it's no longer needed.",
        severity: "low",
        category: "governance",
        riskScore: 20,
      }),
    );
  }

  // Transit Gateway with no active attachments — bills hourly for the
  // gateway itself (~$36/mo per attachment-AZ) with no traffic flowing.
  // Usually a teardown that wasn't finished. Surfaces as cost waste.
  if (r.resourceType === "transit-gateway" && md.attachmentCount === 0) {
    out.push(
      emit(r, {
        title: "Transit Gateway has no active attachments",
        description: `${r.name ?? r.resourceId} is in state ${md.state ?? "?"} but no VPC / VPN / Direct Connect attachments are active. The TGW still bills hourly.`,
        recommendation:
          "If this TGW is no longer needed, delete it. AWS charges per attachment-hour but the gateway itself also bills — orphaned TGWs are a common cleanup item after VPC consolidations.",
        severity: "medium",
        category: "cost",
        riskScore: 45,
        estimatedMonthlySavings: 36,
      }),
    );
  }

  // Missing VPC endpoints for high-traffic AWS services. Adding endpoints
  // is the single most common cost optimization for accounts that move a
  // lot of data to S3/DynamoDB/SSM via NAT gateway (~$0.045/GB).
  if (r.resourceType === "vpc") {
    const missing = Array.isArray(md.missingCommonEndpointServices)
      ? (md.missingCommonEndpointServices as string[])
      : [];
    // Only flag when several common endpoints are missing — a VPC without
    // any S3 endpoint isn't worth a finding if it doesn't talk to S3
    // anyway. Threshold of 3 keeps the rule from firing on toy VPCs.
    if (missing.length >= 3) {
      out.push(
        emit(r, {
          title: `VPC missing common gateway / interface endpoints (${missing.length})`,
          description: `${r.name ?? r.resourceId} lacks endpoints for ${missing.join(", ")}. Traffic to these services routes through NAT, costing ~\$0.045 / GB egress.`,
          recommendation:
            "Add gateway endpoints for s3 and dynamodb (free), and interface endpoints for the highest-traffic services. Most accounts see a 20-50% NAT bill reduction.",
          severity: "low",
          category: "cost",
          riskScore: 30,
          extraEvidence: { missingServices: missing },
        }),
      );
    }
  }

  return out;
}

// ─────────────────────────────────────────────────────────────────
// Load balancer rules
// ─────────────────────────────────────────────────────────────────

function evaluateLoadBalancer(
  r: AwsResource,
): Emitted[] {
  if (r.service !== "load-balancer") return [];
  const md = r.metadata ?? {};
  const out: Emitted[] = [];

  // HTTP listener on a publicly-reachable load balancer — clients
  // negotiate an unencrypted connection. There are still legitimate
  // uses (redirect-to-HTTPS) but we flag and let the customer review.
  const isInternetFacing = md.isInternetFacing === true;
  if (isInternetFacing && md.hasHttpListener === true) {
    out.push(
      emit(r, {
        title: "Public load balancer accepts plain HTTP",
        description: `${r.name ?? r.resourceId} is internet-facing and has at least one listener on the HTTP protocol. Clients can connect without TLS.`,
        recommendation:
          "If HTTP is only used to 301-redirect to HTTPS, document the rule. Otherwise replace the HTTP listener with HTTPS.",
        severity: "high",
        category: "security",
        riskScore: 75,
        extraEvidence: { listeners: md.listeners ?? [] },
      }),
    );
  }

  // Weak TLS policies — pre-TLS-1.2 negotiation is unacceptable for
  // anything carrying data subject to a security framework.
  const weakCount =
    typeof md.weakTlsListenerCount === "number" ? md.weakTlsListenerCount : 0;
  if (weakCount > 0) {
    out.push(
      emit(r, {
        title: "Load balancer using weak TLS policy",
        description: `${r.name ?? r.resourceId} has ${weakCount} listener${weakCount === 1 ? "" : "s"} on a deprecated TLS security policy that still permits TLS 1.0 / 1.1.`,
        recommendation:
          "Upgrade affected listeners to ELBSecurityPolicy-TLS13-1-2-2021-06 (or the latest -TLS13-* policy). No client compatibility impact for modern browsers / SDKs.",
        severity: "medium",
        category: "security",
        riskScore: 60,
        extraEvidence: { weakTlsPolicies: md.weakTlsPolicies ?? [] },
      }),
    );
  }

  // Access logging disabled — required for incident response. NLBs don't
  // emit access logs of the same shape so we don't flag them.
  const accessLogs = md.accessLogsEnabled;
  if (
    r.resourceType === "alb" &&
    accessLogs === false
  ) {
    out.push(
      emit(r, {
        title: "ALB access logs disabled",
        description: `${r.name ?? r.resourceId} doesn't ship access logs to S3. Without them you can't reconstruct request-level activity during an incident.`,
        recommendation:
          "Enable access logs on the LB attributes pointing at an S3 bucket with sensible lifecycle rules (90d STANDARD → GLACIER_IR).",
        severity: "low",
        category: "observability",
        riskScore: 30,
      }),
    );
  }

  // No targets attached — LB still bills for hourly availability. Usually
  // means a deployment was torn down without removing the LB.
  const targetGroupCount =
    typeof md.targetGroupCount === "number" ? md.targetGroupCount : 0;
  const totalTargets =
    typeof md.totalTargets === "number" ? md.totalTargets : 0;
  if (
    (r.resourceType === "alb" || r.resourceType === "nlb") &&
    targetGroupCount === 0
  ) {
    out.push(
      emit(r, {
        title: "Load balancer has no target groups attached",
        description: `${r.name ?? r.resourceId} bills hourly (~\$16-20/mo for the LB alone) but no target groups are attached.`,
        recommendation:
          "If this is leftover from a teardown, delete the LB. Otherwise attach the intended target group.",
        severity: "medium",
        category: "cost",
        riskScore: 50,
        estimatedMonthlySavings: 18,
      }),
    );
  } else if (
    (r.resourceType === "alb" || r.resourceType === "nlb") &&
    totalTargets === 0 &&
    targetGroupCount > 0
  ) {
    out.push(
      emit(r, {
        title: "Load balancer target groups have no targets",
        description: `${r.name ?? r.resourceId} has ${targetGroupCount} target group${targetGroupCount === 1 ? "" : "s"} but zero targets registered. Health checks have nothing to check.`,
        recommendation:
          "Register the intended instances/IPs/Lambdas with the target group, or delete the LB if it's no longer used.",
        severity: "medium",
        category: "reliability",
        riskScore: 50,
      }),
    );
  } else if (
    (r.resourceType === "alb" || r.resourceType === "nlb") &&
    typeof md.healthyTargets === "number" &&
    md.healthyTargets === 0 &&
    totalTargets > 0
  ) {
    out.push(
      emit(r, {
        title: "Load balancer has zero healthy targets",
        description: `${r.name ?? r.resourceId} has ${totalTargets} target${totalTargets === 1 ? "" : "s"} registered but none are passing health checks. Traffic to the LB is failing.`,
        recommendation:
          "Check the target group health-check configuration and the target application logs. Common cause: health check path returning 5xx.",
        severity: "high",
        category: "reliability",
        riskScore: 80,
      }),
    );
  }

  return out;
}

// ─────────────────────────────────────────────────────────────────
// ECS rules (Phase 20.5)
// ─────────────────────────────────────────────────────────────────

function evaluateEcs(r: AwsResource): Emitted[] {
  if (r.service !== "ecs") return [];
  const md = r.metadata ?? {};
  if (r.resourceType !== "service") return [];

  const out: Emitted[] = [];

  // Fargate task with assignPublicIp = ENABLED — task lands on a public
  // subnet with an internet-reachable IP. Usually unintentional;
  // legitimate exposure goes through an ALB / NLB.
  if (
    md.launchType === "FARGATE" &&
    md.assignPublicIp === "ENABLED"
  ) {
    out.push(
      emit(r, {
        title: "Fargate service launches tasks with public IPs",
        description: `${r.name ?? r.resourceId} has assignPublicIp=ENABLED, so every task gets an internet-reachable IP. Exposing app containers directly is rarely intended.`,
        recommendation:
          "Put the service behind an ALB/NLB and set assignPublicIp=DISABLED on the service's network configuration.",
        severity: "high",
        category: "security",
        riskScore: 75,
      }),
    );
  }

  // Service with desired count 0 but still active — leftover config that
  // someone scaled to zero and forgot. No tasks running but still
  // counted as an "active service" in console totals.
  const desired = typeof md.desiredCount === "number" ? md.desiredCount : 0;
  const running = typeof md.runningCount === "number" ? md.runningCount : 0;
  if (md.status === "ACTIVE" && desired === 0 && running === 0) {
    out.push(
      emit(r, {
        title: "ECS service has desired count 0",
        description: `${r.name ?? r.resourceId} is still ACTIVE but isn't running any tasks (desired count = 0). Either delete the service or scale it back up.`,
        recommendation:
          "Delete the service if it's no longer needed. ECS doesn't bill for zero-task services, but they clutter the cluster view and complicate auto-discovery.",
        severity: "low",
        category: "governance",
        riskScore: 25,
      }),
    );
  }

  // Service stuck with pending tasks AND zero running — usually a deploy
  // wedged on a failing task definition. Mid-severity reliability flag.
  const pending = typeof md.pendingCount === "number" ? md.pendingCount : 0;
  if (md.status === "ACTIVE" && pending > 0 && running === 0 && desired > 0) {
    out.push(
      emit(r, {
        title: "ECS service stuck with no running tasks",
        description: `${r.name ?? r.resourceId} has ${pending} pending and 0 running task${pending === 1 ? "" : "s"} (desired=${desired}). Likely a failing deployment.`,
        recommendation:
          "Check the service's events tab and the task definition's most recent stopped task — common causes are missing IAM perms, failing health checks, or container exits.",
        severity: "high",
        category: "reliability",
        riskScore: 80,
      }),
    );
  }

  return out;
}

// ─────────────────────────────────────────────────────────────────
// EKS rules
// ─────────────────────────────────────────────────────────────────

function evaluateEks(r: AwsResource): Emitted[] {
  if (r.service !== "eks") return [];
  const md = r.metadata ?? {};

  if (r.resourceType === "cluster") {
    const out: Emitted[] = [];

    // Public Kubernetes API endpoint without a CIDR restriction is the
    // single worst EKS misconfiguration — anyone on the internet can
    // attempt auth against your control plane.
    if (md.endpointPublicAccess === true && md.publicCidrIsOpen === true) {
      out.push(
        emit(r, {
          title: "EKS cluster API endpoint open to the internet",
          description: `${r.name ?? r.resourceId} has its Kubernetes API endpoint public with publicAccessCidrs = 0.0.0.0/0. Anyone on the internet can attempt to authenticate.`,
          recommendation:
            "Restrict publicAccessCidrs to your office / VPN egress, OR disable endpointPublicAccess entirely and reach the API through a private endpoint + VPC peering / Transit Gateway.",
          severity: "critical",
          category: "security",
          riskScore: 95,
        }),
      );
    }

    // Kubernetes version drift. AWS supports the latest plus three
    // minors back as standard, then a paid extended-support window.
    const behind =
      typeof md.kubernetesMinorsBehindLatest === "number"
        ? md.kubernetesMinorsBehindLatest
        : null;
    if (behind !== null && behind >= 3) {
      out.push(
        emit(r, {
          title: `EKS cluster running an old Kubernetes version (${md.version ?? "?"})`,
          description: `${r.name ?? r.resourceId} is ${behind} minor versions behind the latest. AWS levies extended-support fees on out-of-window clusters and stops shipping CVE patches.`,
          recommendation:
            "Plan a control-plane upgrade. EKS allows in-place minor upgrades — coordinate node-group upgrades immediately after to keep the kubelet/control-plane skew within AWS's supported window.",
          severity: behind >= 5 ? "high" : "medium",
          category: "compliance",
          riskScore: behind >= 5 ? 70 : 55,
          extraEvidence: { version: md.version, minorsBehind: behind },
        }),
      );
    }

    // Secrets-encryption not enabled. Kubernetes secrets sit in etcd
    // plaintext unless KMS envelope encryption is configured. Critical
    // for any cluster that holds DB creds / API tokens.
    if (md.secretsEncryptionEnabled === false) {
      out.push(
        emit(r, {
          title: "EKS cluster has no Kubernetes secrets encryption",
          description: `${r.name ?? r.resourceId} does not encrypt Kubernetes secrets with KMS envelope encryption. Secrets stored in etcd are accessible to anyone with cluster admin.`,
          recommendation:
            "Associate a KMS key with the cluster's encryptionConfig (Kubernetes resources: [\"secrets\"]). One-time setup; existing secrets get re-encrypted on next write.",
          severity: "high",
          category: "security",
          riskScore: 75,
        }),
      );
    }

    return out;
  }

  if (r.resourceType === "nodegroup") {
    // Nodegroup health issues — AWS detects problems like EC2 launch
    // failures, mis-tagged subnets, etc., and surfaces them via the
    // Health.Issues array. If anything's in there, surface it.
    if (md.hasIssues === true) {
      const issues = Array.isArray(md.health) ? md.health : [];
      return [
        emit(r, {
          title: "EKS node group has health issues",
          description: `${r.name ?? r.resourceId} has ${issues.length} active health issue${issues.length === 1 ? "" : "s"} reported by AWS.`,
          recommendation:
            "Open the node group in the EKS console — AWS's health page lists the specific issue and its remediation (usually a missing IAM permission, untagged subnet, or capacity quota).",
          severity: "high",
          category: "reliability",
          riskScore: 75,
          extraEvidence: { issues },
        }),
      ];
    }
  }

  return [];
}

// ─────────────────────────────────────────────────────────────────
// ECR rules
// ─────────────────────────────────────────────────────────────────

function evaluateEcr(r: AwsResource): Emitted[] {
  if (r.service !== "ecr" || r.resourceType !== "repository") return [];
  const md = r.metadata ?? {};
  const out: Emitted[] = [];

  // Repo policy with Principal: * — anyone with the repository URI can
  // pull images. Sometimes intentional (truly public images), but most
  // teams using ECR Private explicitly didn't mean to.
  if (md.policyAllowsAnyone === true) {
    out.push(
      emit(r, {
        title: "ECR repository policy allows \"Principal: *\"",
        description: `${r.name ?? r.resourceId} can be pulled by any AWS account / principal. If you meant the images to be public, ECR Public is a better fit.`,
        recommendation:
          "Replace the wildcard principal with specific account IDs or principal ARNs. If the images are intentionally public, migrate to the ECR Public Gallery instead.",
        severity: "critical",
        category: "security",
        riskScore: 90,
      }),
    );
  }

  // Image scanning disabled. ECR Basic scanning is free and surfaces
  // CVEs on push — there's no good reason to leave it off.
  if (md.scanOnPush === false) {
    out.push(
      emit(r, {
        title: "ECR repository has image scanning disabled",
        description: `${r.name ?? r.resourceId} doesn't scan images for vulnerabilities on push. Basic scanning is free.`,
        recommendation:
          "Enable scan-on-push in the repository settings. For deeper coverage, opt into ECR Enhanced Scanning (powered by Inspector).",
        severity: "medium",
        category: "security",
        riskScore: 55,
      }),
    );
  }

  // No lifecycle policy — old image tags accumulate forever and ECR
  // storage is $0.10/GB/mo. Lifecycle policies are free to define.
  if (md.hasLifecyclePolicy === false) {
    out.push(
      emit(r, {
        title: "ECR repository has no lifecycle policy",
        description: `${r.name ?? r.resourceId} keeps every image tag forever. Untagged + stale tags add up to real storage cost.`,
        recommendation:
          "Add a lifecycle rule: keep last 30 tags + expire untagged images older than 7 days. Adjust counts based on your deploy frequency.",
        severity: "low",
        category: "cost",
        riskScore: 25,
      }),
    );
  }

  return out;
}

// ─────────────────────────────────────────────────────────────────
// DynamoDB rules (Phase 20.6)
// ─────────────────────────────────────────────────────────────────

function evaluateDynamoDb(r: AwsResource): Emitted[] {
  if (r.service !== "dynamodb" || r.resourceType !== "table") return [];
  const md = r.metadata ?? {};
  const out: Emitted[] = [];

  // PITR disabled — the customer's protection against accidental
  // writes / drops. Free to flip on (storage charges apply at a small
  // per-GB rate).
  if (md.pitrEnabled === false) {
    out.push(
      emit(r, {
        title: "DynamoDB Point-in-Time Recovery disabled",
        description: `${r.name ?? r.resourceId} has PITR off. There's no rollback path if data is accidentally deleted or overwritten.`,
        recommendation:
          "Enable PITR in the table's Backups tab. Recovery window is 35 days, and storage cost is typically a small percentage of total table cost.",
        severity: "high",
        category: "reliability",
        riskScore: 75,
      }),
    );
  }

  // Provisioned-mode table with no autoscaling — almost always a cost
  // overshoot. PROVISIONED + no autoscaling means the customer is
  // statically over-paying for capacity at low traffic and under-
  // provisioned at peak. The scanner can't tell from the table shape
  // alone whether autoscaling is attached (that lives in App Auto
  // Scaling), so we flag the PROVISIONED case as low severity to
  // encourage review without false alarming the cases that ARE properly
  // autoscaled.
  if (md.isProvisioned === true) {
    out.push(
      emit(r, {
        title: "DynamoDB table using PROVISIONED billing",
        description: `${r.name ?? r.resourceId} is on PROVISIONED capacity (read=${md.provisionedReadCapacity ?? "?"}, write=${md.provisionedWriteCapacity ?? "?"}). Without auto-scaling configured, you over-pay at low traffic and throttle at peak.`,
        recommendation:
          "Consider switching to PAY_PER_REQUEST for variable workloads, or add Application Auto Scaling policies if you need predictable PROVISIONED cost.",
        severity: "low",
        category: "cost",
        riskScore: 30,
      }),
    );
  }

  return out;
}

// ─────────────────────────────────────────────────────────────────
// API Gateway rules
//
// Fires for both REST APIs (resourceType "rest-api") and HTTP/WebSocket
// APIs (resourceType "http-api" / "websocket-api"). Stage-level flags
// were rolled up into the API resource shape during inventory.
// ─────────────────────────────────────────────────────────────────

function evaluateApiGateway(
  r: AwsResource,
): Emitted[] {
  if (r.service !== "api-gateway") return [];
  const md = r.metadata ?? {};
  const out: Emitted[] = [];

  const isPublic = md.isPublic === true;
  const hasAnyAuthorizers = md.hasAnyAuthorizers === true;
  const stageCount =
    typeof md.stageCount === "number" ? md.stageCount : 0;

  // Public API with no authorizers configured. The rule doesn't claim
  // the API has NO auth (a method could use IAM-sigv4 or API key auth
  // without an authorizer), but no authorizer at all is the canonical
  // shape of an exposed-to-the-internet endpoint with no Lambda/JWT
  // auth in front.
  if (isPublic && !hasAnyAuthorizers && stageCount > 0) {
    out.push(
      emit(r, {
        title: "Public API Gateway has no authorizers",
        description: `${r.name ?? r.resourceId} (${md.protocol ?? "?"}) is reachable from the internet but has no Lambda or JWT authorizers configured. If individual methods rely solely on the AWS_IAM mechanism, audit them — many setups leave methods open by accident.`,
        recommendation:
          "Configure a Lambda or JWT authorizer at the API level, or document the AWS_IAM / API-key-based auth strategy for each route. For HTTP APIs, JWT authorizers are the simplest path.",
        severity: "high",
        category: "security",
        riskScore: 75,
      }),
    );
  }

  // Stage-level access logs disabled. Without these the customer can't
  // reconstruct request-level activity during an incident.
  const stagesWithoutLogs =
    typeof md.stagesWithoutAccessLogs === "number"
      ? md.stagesWithoutAccessLogs
      : 0;
  if (stagesWithoutLogs > 0 && stageCount > 0) {
    out.push(
      emit(r, {
        title: `API Gateway stages without access logging (${stagesWithoutLogs}/${stageCount})`,
        description: `${r.name ?? r.resourceId} has ${stagesWithoutLogs} stage${stagesWithoutLogs === 1 ? "" : "s"} with access logging disabled. CloudTrail captures management plane only — request bodies / paths require stage access logs.`,
        recommendation:
          "Enable access logging on each stage pointing at a CloudWatch Logs group or Kinesis Firehose. Use the $context.requestId / $context.error.message format for IR-friendly entries.",
        severity: "low",
        category: "observability",
        riskScore: 30,
      }),
    );
  }

  // Stage-level throttling missing. Without it the customer is paying
  // by-request for any traffic spike, including bot floods.
  const stagesWithoutThrottling =
    typeof md.stagesWithoutThrottling === "number"
      ? md.stagesWithoutThrottling
      : 0;
  if (stagesWithoutThrottling > 0 && stageCount > 0 && isPublic) {
    out.push(
      emit(r, {
        title: `Public API stages without throttling (${stagesWithoutThrottling}/${stageCount})`,
        description: `${r.name ?? r.resourceId} has ${stagesWithoutThrottling} public stage${stagesWithoutThrottling === 1 ? "" : "s"} with no throttling limits. A traffic spike or scraping bot can drive cost and load arbitrarily high.`,
        recommendation:
          "Set stage-level throttling (default route settings → throttling burst + rate) at the upper bound of your expected normal load.",
        severity: "medium",
        category: "cost",
        riskScore: 50,
      }),
    );
  }

  return out;
}

// ─────────────────────────────────────────────────────────────────
// CloudFront rules (Phase 20.7)
// ─────────────────────────────────────────────────────────────────

function evaluateCloudFront(r: AwsResource): Emitted[] {
  if (r.service !== "cloudfront" || r.resourceType !== "distribution") return [];
  const md = r.metadata ?? {};
  // Skip disabled distributions — they don't serve traffic, no rule fires.
  if (md.enabled === false) return [];

  const out: Emitted[] = [];

  // Viewer protocol policy = allow-all means HTTP requests aren't
  // redirected to HTTPS. Modern web stack should always at minimum
  // 301-redirect HTTP → HTTPS.
  if (md.allowsHttpFromClients === true) {
    out.push(
      emit(r, {
        title: "CloudFront distribution allows plain HTTP from clients",
        description: `${r.name ?? r.resourceId} has the default viewer protocol policy set to allow-all. Clients can connect without TLS.`,
        recommendation:
          "Change the default cache behavior viewer protocol policy to \"redirect-to-https\" (or \"https-only\" if no HTTP clients exist).",
        severity: "high",
        category: "security",
        riskScore: 75,
      }),
    );
  }

  // Weak minimum TLS protocol version — pre-2021 policies still
  // negotiate TLS 1.0/1.1 ciphers on the fallback path.
  if (md.usesWeakTls === true) {
    out.push(
      emit(r, {
        title: "CloudFront distribution uses weak TLS minimum protocol",
        description: `${r.name ?? r.resourceId} negotiates ${md.minimumProtocolVersion ?? "an old TLS policy"}, which permits TLS 1.0 / 1.1.`,
        recommendation:
          "Switch to TLSv1.2_2021 (or TLSv1.3_2024 if you don't need any 1.2 fallback). Modern browsers / clients won't notice the change.",
        severity: "medium",
        category: "security",
        riskScore: 55,
        extraEvidence: { minimumProtocolVersion: md.minimumProtocolVersion ?? null },
      }),
    );
  }

  // No WAF attached to a public distribution. Easy attack surface;
  // standalone CloudFront has no rate-limit / OWASP-rule protection.
  if (md.hasWaf === false) {
    out.push(
      emit(r, {
        title: "CloudFront distribution has no WAF attached",
        description: `${r.name ?? r.resourceId} doesn't have a Web ACL bound to it — there's no managed-rule protection for SQLi/XSS/bot traffic at the edge.`,
        recommendation:
          "Attach an AWS WAF Web ACL with at least the Core Rule Set + Known Bad Inputs managed rule groups. Rate-limit by IP for hot endpoints.",
        severity: "medium",
        category: "security",
        riskScore: 55,
      }),
    );
  }

  // Origin protocol policy = http-only or match-viewer means the
  // distribution → origin leg goes over plain HTTP. Even if viewer
  // traffic is HTTPS, the inside leg leaks plaintext.
  const httpOnlyOrigins =
    typeof md.httpOnlyOriginCount === "number" ? md.httpOnlyOriginCount : 0;
  if (httpOnlyOrigins > 0) {
    const ids = Array.isArray(md.httpOnlyOriginIds)
      ? (md.httpOnlyOriginIds as string[])
      : [];
    out.push(
      emit(r, {
        title: `CloudFront origin connection uses HTTP (${httpOnlyOrigins} origin${httpOnlyOrigins === 1 ? "" : "s"})`,
        description: `${r.name ?? r.resourceId} has ${httpOnlyOrigins} origin${httpOnlyOrigins === 1 ? "" : "s"} (${ids.join(", ") || "?"}) configured with http-only or match-viewer protocol policy. CloudFront → origin traffic is unencrypted in transit.`,
        recommendation:
          "Change each origin's protocol policy to https-only. If the origin doesn't support TLS, fix that first — modern origins (ALB, S3, API Gateway) all do.",
        severity: "high",
        category: "security",
        riskScore: 75,
        extraEvidence: { httpOnlyOriginIds: ids },
      }),
    );
  }

  // Access logging disabled. Standard control for any internet-facing
  // edge service — without it the customer can't reconstruct CDN-side
  // request data for an incident.
  if (md.accessLogsEnabled === false) {
    out.push(
      emit(r, {
        title: "CloudFront access logs disabled",
        description: `${r.name ?? r.resourceId} doesn't ship access logs to S3. Edge-level request data is invisible to incident response.`,
        recommendation:
          "Enable Standard logging on the distribution and point it at an S3 bucket with sensible lifecycle (90d STANDARD → GLACIER_IR).",
        severity: "low",
        category: "observability",
        riskScore: 30,
      }),
    );
  }

  return out;
}

// ─────────────────────────────────────────────────────────────────
// Route 53 rules
// ─────────────────────────────────────────────────────────────────

function evaluateRoute53(r: AwsResource): Emitted[] {
  if (r.service !== "route53" || r.resourceType !== "hosted-zone") return [];
  const md = r.metadata ?? {};

  // Wildcard records on a public hosted zone — common source of
  // accidental subdomain takeovers (any unclaimed subdomain resolves
  // to the wildcard target).
  if (md.isPublic === true) {
    const wildcardCount =
      typeof md.wildcardRecordCount === "number"
        ? md.wildcardRecordCount
        : 0;
    if (wildcardCount > 0) {
      return [
        emit(r, {
          title: `Public hosted zone has wildcard record (${wildcardCount})`,
          description: `${r.name ?? r.resourceId} contains ${wildcardCount} wildcard record${wildcardCount === 1 ? "" : "s"}. Any unclaimed subdomain resolves to the wildcard target — risky if the target host is recyclable (heroku, github pages, etc.).`,
          recommendation:
            "Replace wildcards with explicit records, or restrict the target to a host you control end-to-end (your ALB / CloudFront distribution, not a third-party service).",
          severity: "medium",
          category: "security",
          riskScore: 55,
        }),
      ];
    }
  }

  return [];
}

// ─────────────────────────────────────────────────────────────────
// Reserved Instances rules (Phase 20.8)
// ─────────────────────────────────────────────────────────────────

function evaluateReservedInstances(
  r: AwsResource,
): Emitted[] {
  if (r.service !== "reserved-instances" || r.resourceType !== "ec2-ri") {
    return [];
  }
  const md = r.metadata ?? {};
  // Only flag active commitments — payment-pending / retired ones aren't
  // actionable.
  if (md.isActive !== true) return [];

  const days =
    typeof md.daysUntilExpiration === "number"
      ? md.daysUntilExpiration
      : null;
  if (days == null) return [];

  if (days <= COMMITMENT_EXPIRING_CRITICAL_DAYS) {
    return [
      emit(r, {
        title: `Reserved Instance expiring in ${days} day${days === 1 ? "" : "s"}`,
        description: `${r.name ?? r.resourceId} expires soon. Without renewal, on-demand pricing kicks in immediately when the term ends.`,
        recommendation:
          "Buy a replacement RI or Savings Plan now if the underlying workload still exists. Confirm the procurement decision before expiration day.",
        severity: "high",
        category: "cost",
        riskScore: 70,
        extraEvidence: { daysUntilExpiration: days },
      }),
    ];
  }
  if (days <= COMMITMENT_EXPIRING_SOON_DAYS) {
    return [
      emit(r, {
        title: `Reserved Instance expiring in ${days} days`,
        description: `${r.name ?? r.resourceId} reaches the end of its term in under ${COMMITMENT_EXPIRING_SOON_DAYS} days.`,
        recommendation:
          "Plan the renewal decision. Consider Savings Plans instead of an EC2 RI if the workload's instance family is changing.",
        severity: "medium",
        category: "cost",
        riskScore: 45,
        extraEvidence: { daysUntilExpiration: days },
      }),
    ];
  }
  return [];
}

// ─────────────────────────────────────────────────────────────────
// Savings Plans rules
//
// Two per-resource rules and one "deduplicated account-wide" rule that
// fires only on the first SP encountered per scan. The account-wide
// utilization signal is shared across every SP resource, so emitting
// the rule once is enough.
// ─────────────────────────────────────────────────────────────────

function evaluateSavingsPlans(
  r: AwsResource,
): Emitted[] {
  if (r.service !== "savings-plans" || r.resourceType !== "savings-plan") {
    return [];
  }
  const md = r.metadata ?? {};
  const out: Emitted[] = [];

  // Expiration — same thresholds as RIs.
  if (md.isActive === true) {
    const days =
      typeof md.daysUntilExpiration === "number"
        ? md.daysUntilExpiration
        : null;
    if (days != null) {
      if (days <= COMMITMENT_EXPIRING_CRITICAL_DAYS) {
        out.push(
          emit(r, {
            title: `Savings Plan expiring in ${days} day${days === 1 ? "" : "s"}`,
            description: `${r.name ?? r.resourceId} reaches the end of its term soon. Without renewal, on-demand pricing kicks in immediately.`,
            recommendation:
              "Buy a replacement Savings Plan now if the workload still exists. The new plan starts the moment you commit; no overlap needed.",
            severity: "high",
            category: "cost",
            riskScore: 70,
            extraEvidence: { daysUntilExpiration: days },
          }),
        );
      } else if (days <= COMMITMENT_EXPIRING_SOON_DAYS) {
        out.push(
          emit(r, {
            title: `Savings Plan expiring in ${days} days`,
            description: `${r.name ?? r.resourceId} reaches the end of its term in under ${COMMITMENT_EXPIRING_SOON_DAYS} days.`,
            recommendation:
              "Plan the renewal decision. Compare 1-year vs 3-year terms based on current spend trends.",
            severity: "medium",
            category: "cost",
            riskScore: 45,
            extraEvidence: { daysUntilExpiration: days },
          }),
        );
      }
    }
  }

  return out;
}

// ─────────────────────────────────────────────────────────────────
// AWS Budgets rules
// ─────────────────────────────────────────────────────────────────

function evaluateBudgets(r: AwsResource): Emitted[] {
  if (r.service !== "budgets" || r.resourceType !== "budget") return [];
  const md = r.metadata ?? {};
  const out: Emitted[] = [];

  // Budget exceeded — actual spend over the configured limit. Customer
  // needs to know now, not later.
  if (md.exceededActual === true) {
    out.push(
      emit(r, {
        title: `Budget "${md.budgetName ?? r.name}" exceeded`,
        description: `Actual spend ($${md.actualSpend ?? "?"}) is over the configured limit ($${md.limitAmount ?? "?"}). Whatever you intended this budget to gate is already over.`,
        recommendation:
          "Investigate the spend spike via Cost Explorer's same-period filter. If the spike is intentional, raise the budget; if not, find the runaway resource and stop it.",
        severity: "high",
        category: "cost",
        riskScore: 70,
      }),
    );
  } else if (md.exceededForecast === true) {
    out.push(
      emit(r, {
        title: `Budget "${md.budgetName ?? r.name}" forecasted to exceed`,
        description: `Forecast spend ($${md.forecastedSpend ?? "?"}) projects over the configured limit ($${md.limitAmount ?? "?"}) for the current period.`,
        recommendation:
          "Open Cost Explorer with the same dimensions as the budget to spot the cost driver. Adjust workloads or raise the budget before period end.",
        severity: "medium",
        category: "cost",
        riskScore: 50,
      }),
    );
  }

  // Budget with no notifications / subscribers. Common
  // misconfiguration: someone creates the budget but forgets the
  // alert step, so the customer never hears about overruns.
  if (md.hasSubscribers === false) {
    out.push(
      emit(r, {
        title: `Budget "${md.budgetName ?? r.name}" has no subscribers`,
        description: `${r.name ?? r.resourceId} has ${md.notificationCount ?? 0} notification${md.notificationCount === 1 ? "" : "s"} but 0 subscribers. Alerts have nowhere to go.`,
        recommendation:
          "Add at least one email or SNS subscriber to each notification on this budget.",
        severity: "medium",
        category: "cost",
        riskScore: 50,
      }),
    );
  }

  return out;
}

// ─────────────────────────────────────────────────────────────────
// Cost Optimization Hub rules
//
// AWS already classifies each recommendation by action type +
// estimated savings. Rather than re-deriving severity from those, we
// map AWS's `implementationEffort` + savings to our severity ladder.
// ─────────────────────────────────────────────────────────────────

function evaluateCostOptimizationHub(
  r: AwsResource,
): Emitted[] {
  if (
    r.service !== "cost-optimization-hub" ||
    r.resourceType !== "recommendation"
  ) {
    return [];
  }
  const md = r.metadata ?? {};
  const savings =
    typeof md.estimatedMonthlySavings === "number"
      ? md.estimatedMonthlySavings
      : 0;
  // Skip low-value recommendations to keep the dashboard from drowning
  // in $1/month signals.
  if (savings < 10) return [];

  // Severity proxy from savings magnitude. The AWS recommendation
  // already comes from a service the customer can trust, so we don't
  // double-flag; we just classify into the existing ladder.
  const severity =
    savings >= 1000
      ? "high"
      : savings >= 200
        ? "medium"
        : "low";
  const action = md.actionType ?? "Recommendation";
  return [
    emit(r, {
      title: `AWS recommendation: ${action} (~$${Math.round(savings)}/mo)`,
      description: `Cost Optimization Hub identified ${md.targetResourceId ?? "a resource"} for action "${action}". Estimated monthly savings: $${Math.round(savings)}.`,
      recommendation:
        md.implementationEffort
          ? `Implementation effort: ${md.implementationEffort}. ${md.restartNeeded ? "Restart required." : "No restart required."}`
          : "Open the Cost Optimization Hub console to review the recommended action and apply it.",
      severity,
      category: "cost",
      riskScore: severity === "high" ? 70 : severity === "medium" ? 50 : 30,
      estimatedMonthlySavings: Math.round(savings * 100) / 100,
      extraEvidence: {
        actionType: md.actionType,
        currentResourceType: md.currentResourceType,
        recommendedResourceType: md.recommendedResourceType,
        targetResourceArn: md.targetResourceArn,
      },
    }),
  ];
}

// ─────────────────────────────────────────────────────────────────
// Phase B rules — nice-to-have services
// ─────────────────────────────────────────────────────────────────

function evaluateElastiCache(r: AwsResource): Emitted[] {
  if (r.service !== "elasticache") return [];
  const md = r.metadata ?? {};
  const out: Emitted[] = [];
  if (md.atRestEncryptionEnabled === false) {
    out.push(
      emit(r, {
        title: "ElastiCache cluster has at-rest encryption disabled",
        description: `${r.name ?? r.resourceId} stores cached data unencrypted at rest.`,
        recommendation:
          "Enable at-rest encryption (requires recreating the cluster — copy data into a new encrypted cluster, then cut over).",
        severity: "high",
        category: "security",
        riskScore: 75,
      }),
    );
  }
  if (md.transitEncryptionEnabled === false) {
    out.push(
      emit(r, {
        title: "ElastiCache cluster has in-transit encryption disabled",
        description: `${r.name ?? r.resourceId} accepts client connections without TLS.`,
        recommendation:
          "Enable TLS in-transit encryption + AUTH token. Clients need updated connection strings to use rediss://.",
        severity: "high",
        category: "security",
        riskScore: 70,
      }),
    );
  }
  if (md.snapshotsEnabled === false) {
    out.push(
      emit(r, {
        title: "ElastiCache cluster has backups disabled",
        description: `${r.name ?? r.resourceId} has snapshot retention set to 0 — no point-in-time recovery available.`,
        recommendation:
          "Set SnapshotRetentionLimit to at least 1 (typically 7) and configure a SnapshotWindow.",
        severity: "medium",
        category: "reliability",
        riskScore: 55,
      }),
    );
  }
  if (md.isOldEngine === true) {
    out.push(
      emit(r, {
        title: `ElastiCache cluster on old engine version ${md.engineVersion ?? "?"}`,
        description: `${r.name ?? r.resourceId} runs an out-of-support Redis major version.`,
        recommendation:
          "Plan a Redis 7.x upgrade. Most workloads upgrade in-place with minimal change; verify Redis 7.x compatibility for any client libraries first.",
        severity: "medium",
        category: "compliance",
        riskScore: 50,
      }),
    );
  }
  return out;
}

function evaluateEfs(r: AwsResource): Emitted[] {
  if (r.service !== "efs" || r.resourceType !== "file-system") return [];
  const md = r.metadata ?? {};
  const out: Emitted[] = [];
  if (md.encrypted === false) {
    out.push(
      emit(r, {
        title: "EFS file system not encrypted at rest",
        description: `${r.name ?? r.resourceId} stores data unencrypted. Cannot be enabled after creation — must recreate.`,
        recommendation:
          "Create a new encrypted EFS file system and migrate data via aws-datasync or rsync; delete the unencrypted one.",
        severity: "high",
        category: "security",
        riskScore: 70,
      }),
    );
  }
  if (md.backupEnabled === false) {
    out.push(
      emit(r, {
        title: "EFS file system has backups disabled",
        description: `${r.name ?? r.resourceId} doesn't have AWS Backup retention enabled.`,
        recommendation:
          "Turn on automatic backups in the file system's Backup tab. AWS Backup charges per GB-month — usually pennies on top of the EFS bill itself.",
        severity: "medium",
        category: "reliability",
        riskScore: 50,
      }),
    );
  }
  if (md.hasLifecyclePolicy === false) {
    out.push(
      emit(r, {
        title: "EFS file system has no lifecycle policy",
        description: `${r.name ?? r.resourceId} keeps every file on STANDARD storage forever. STANDARD-IA is 92% cheaper.`,
        recommendation:
          "Add a lifecycle rule (e.g. → STANDARD-IA at 30 days) in the file system settings. No application impact; files are transparently tiered.",
        severity: "low",
        category: "cost",
        riskScore: 30,
      }),
    );
  }
  return out;
}

function evaluateFsx(r: AwsResource): Emitted[] {
  if (r.service !== "fsx" || r.resourceType !== "file-system") return [];
  const md = r.metadata ?? {};
  const out: Emitted[] = [];
  if (md.backupEnabled === false) {
    out.push(
      emit(r, {
        title: "FSx file system has no automatic backups",
        description: `${r.name ?? r.resourceId} (${md.fsType ?? "?"}) has AutomaticBackupRetentionDays set to 0.`,
        recommendation:
          "Set automatic backup retention to at least 7 days. Backups roll over the existing storage cost at the standard AWS Backup rate.",
        severity: "medium",
        category: "reliability",
        riskScore: 55,
      }),
    );
  }
  if (md.usesCustomerKey === false && md.kmsKeyId == null) {
    // FSx is encrypted by default with an AWS-managed key. Customers
    // pursuing SOC 2 / FedRAMP often need a customer-managed key.
    out.push(
      emit(r, {
        title: "FSx file system uses AWS-managed KMS key",
        description: `${r.name ?? r.resourceId} encrypts with the default aws/fsx key. Customers under SOC 2 / FedRAMP usually require a customer-managed key.`,
        recommendation:
          "Recreate the file system with a customer-managed KMS key referenced in KmsKeyId. Encryption-key changes can't be made in place.",
        severity: "low",
        category: "compliance",
        riskScore: 35,
      }),
    );
  }
  return out;
}

function evaluateSecurityHub(r: AwsResource): Emitted[] {
  if (r.service !== "security-hub" || r.resourceType !== "service-state") return [];
  const md = r.metadata ?? {};
  if (md.isEnabled === false) {
    return [
      emit(r, {
        title: "Security Hub disabled in this region",
        description: `Security Hub is not enabled in ${r.region ?? "this region"}. Customers benchmarking against CIS / PCI / AWS FSBP miss continuous control evaluation.`,
        recommendation:
          "Enable Security Hub from the AWS console. Subscribe to at least AWS Foundational Security Best Practices.",
        severity: "medium",
        category: "compliance",
        riskScore: 50,
      }),
    ];
  }
  const out: Emitted[] = [];
  if (md.standardsCount === 0) {
    out.push(
      emit(r, {
        title: "Security Hub enabled but no standards subscribed",
        description: `Security Hub is on in ${r.region ?? "this region"} but no standards are active — there are no controls to evaluate.`,
        recommendation:
          "Subscribe to at least AWS Foundational Security Best Practices (FSBP). Add CIS / PCI if your compliance program requires.",
        severity: "medium",
        category: "compliance",
        riskScore: 50,
      }),
    );
  }
  const sev = md.severityCounts as Record<string, number> | undefined;
  if (sev && (sev.CRITICAL ?? 0) > 0) {
    out.push(
      emit(r, {
        title: `Security Hub: ${sev.CRITICAL} active critical findings`,
        description: `Security Hub reports ${sev.CRITICAL} CRITICAL + ${sev.HIGH ?? 0} HIGH active finding${sev.CRITICAL === 1 ? "" : "s"} in ${r.region ?? "this region"}.`,
        recommendation:
          "Triage in the Security Hub console. Critical findings usually map to publicly exposed resources or active threats.",
        severity: "critical",
        category: "security",
        riskScore: 90,
      }),
    );
  } else if (sev && (sev.HIGH ?? 0) > 0) {
    out.push(
      emit(r, {
        title: `Security Hub: ${sev.HIGH} active high-severity findings`,
        description: `Security Hub reports ${sev.HIGH} HIGH active finding${sev.HIGH === 1 ? "" : "s"} in ${r.region ?? "this region"}.`,
        recommendation:
          "Triage in the Security Hub console. High findings usually map to broken IAM / open ingress / missing encryption.",
        severity: "high",
        category: "security",
        riskScore: 75,
      }),
    );
  }
  return out;
}

function evaluateGuardDuty(r: AwsResource): Emitted[] {
  if (r.service !== "guardduty" || r.resourceType !== "service-state") return [];
  const md = r.metadata ?? {};
  if (md.isEnabled === false) {
    return [
      emit(r, {
        title: "GuardDuty disabled in this region",
        description: `GuardDuty isn't running in ${r.region ?? "this region"}. Threat detection (compromised credentials, crypto miners, anomalous API calls) is off.`,
        recommendation:
          "Enable GuardDuty from the AWS console. Free trial is 30 days; pricing is usage-based after.",
        severity: "high",
        category: "security",
        riskScore: 70,
      }),
    ];
  }
  const out: Emitted[] = [];
  const critical = typeof md.activeFindingsCriticalCount === "number" ? md.activeFindingsCriticalCount : 0;
  const high = typeof md.activeFindingsHighCount === "number" ? md.activeFindingsHighCount : 0;
  if (critical > 0) {
    out.push(
      emit(r, {
        title: `GuardDuty: ${critical} critical-severity finding${critical === 1 ? "" : "s"}`,
        description: `GuardDuty reports ${critical} critical + ${high} high active finding${critical === 1 ? "" : "s"} in ${r.region ?? "this region"}.`,
        recommendation:
          "Triage in the GuardDuty console immediately. Critical findings usually mean active compromise or crypto-mining.",
        severity: "critical",
        category: "security",
        riskScore: 95,
      }),
    );
  } else if (high > 0) {
    out.push(
      emit(r, {
        title: `GuardDuty: ${high} high-severity finding${high === 1 ? "" : "s"}`,
        description: `GuardDuty reports ${high} high active finding${high === 1 ? "" : "s"} in ${r.region ?? "this region"}.`,
        recommendation: "Triage in the GuardDuty console.",
        severity: "high",
        category: "security",
        riskScore: 80,
      }),
    );
  }
  return out;
}

function evaluateInspector(r: AwsResource): Emitted[] {
  if (r.service !== "inspector" || r.resourceType !== "service-state") return [];
  const md = r.metadata ?? {};
  if (md.isEnabled === false) {
    return [
      emit(r, {
        title: "Inspector disabled in this region",
        description: `Amazon Inspector v2 isn't enabled in ${r.region ?? "this region"}. No CVE scanning of EC2 / ECR / Lambda.`,
        recommendation:
          "Enable Inspector from the AWS console. Pricing is per resource scanned; small accounts often see <$10/mo.",
        severity: "medium",
        category: "compliance",
        riskScore: 50,
      }),
    ];
  }
  const out: Emitted[] = [];
  const critical = typeof md.criticalFindingCount === "number" ? md.criticalFindingCount : 0;
  const high = typeof md.highFindingCount === "number" ? md.highFindingCount : 0;
  if (critical > 0) {
    out.push(
      emit(r, {
        title: `Inspector: ${critical} critical CVE finding${critical === 1 ? "" : "s"}`,
        description: `Inspector v2 reports ${critical} critical + ${high} high active vulnerability finding${critical === 1 ? "" : "s"} in ${r.region ?? "this region"}.`,
        recommendation:
          "Open Inspector findings list, sort by severity, and patch CVEs starting with the most exposed (EC2 public-facing, ECR images in production repos).",
        severity: "critical",
        category: "security",
        riskScore: 90,
      }),
    );
  } else if (high > 0) {
    out.push(
      emit(r, {
        title: `Inspector: ${high} high-severity CVE finding${high === 1 ? "" : "s"}`,
        description: `Inspector v2 reports ${high} high active vulnerability finding${high === 1 ? "" : "s"} in ${r.region ?? "this region"}.`,
        recommendation: "Triage by exposure (public > private) and patch.",
        severity: "high",
        category: "security",
        riskScore: 75,
      }),
    );
  }
  return out;
}

function evaluateMacie(r: AwsResource): Emitted[] {
  if (r.service !== "macie" || r.resourceType !== "service-state") return [];
  const md = r.metadata ?? {};
  if (md.isEnabled === false) {
    // Macie is opt-in and pricier than Security Hub / GuardDuty; we
    // surface as low severity rather than push it on customers who
    // haven't signed up for sensitive-data discovery.
    return [
      emit(r, {
        title: "Macie disabled in this region",
        description: `Amazon Macie isn't enabled in ${r.region ?? "this region"}. No automatic sensitive-data discovery in S3 buckets.`,
        recommendation:
          "If your workload includes S3 buckets holding PII / financial / healthcare data, enable Macie. Pricing is per-GB-scanned.",
        severity: "low",
        category: "compliance",
        riskScore: 25,
      }),
    ];
  }
  const findings = typeof md.findingsTotal === "number" ? md.findingsTotal : 0;
  if (findings > 0) {
    return [
      emit(r, {
        title: `Macie: ${findings} sensitive-data finding${findings === 1 ? "" : "s"}`,
        description: `Macie reports ${findings} sensitive-data finding${findings === 1 ? "" : "s"} in ${r.region ?? "this region"} — likely PII or credentials in S3 buckets.`,
        recommendation:
          "Triage findings in the Macie console. Public-bucket findings are the highest priority.",
        severity: "high",
        category: "security",
        riskScore: 80,
      }),
    ];
  }
  return [];
}

function evaluateCloudWatchAlarms(
  r: AwsResource,
): Emitted[] {
  if (r.service !== "cloudwatch-alarms") return [];
  const md = r.metadata ?? {};
  // Single rule for now — alarm exists with no actions attached. The
  // "no alarms on production" cross-cutting rule needs the aggregate
  // pass with the resource graph; left for a future enhancement.
  if (md.actionsEnabled === false || md.hasActions === false) {
    return [
      emit(r, {
        title: "CloudWatch alarm has no actions configured",
        description: `${r.name ?? r.resourceId} is in state ${md.state ?? "?"} but has no alarm actions. Nothing happens when it fires.`,
        recommendation:
          "Attach an SNS topic or AutoScaling action to the alarm so it actually notifies somebody / does something.",
        severity: "low",
        category: "observability",
        riskScore: 30,
      }),
    ];
  }
  return [];
}

function evaluateCloudWatchLogs(
  r: AwsResource,
): Emitted[] {
  if (r.service !== "cloudwatch-logs" || r.resourceType !== "log-group") return [];
  const md = r.metadata ?? {};
  const out: Emitted[] = [];
  // "Never expire" retention is the AWS default — most accounts have
  // dozens of these, and the storage bill compounds for years.
  if (md.hasRetention === false) {
    const gib = typeof md.storedGiB === "number" ? md.storedGiB : 0;
    // Roughly $0.03/GB/mo standard CloudWatch Logs storage.
    const savings = Math.max(1, Math.round(gib * 0.03));
    out.push(
      emit(r, {
        title: "Log group has Never-Expire retention",
        description: `${r.name ?? r.resourceId} has no retention policy — logs accumulate forever (${gib} GiB stored).`,
        recommendation:
          "Set a retention period (typically 30 / 90 / 365 days depending on compliance needs). AWS automatically purges older log events.",
        severity: gib > 100 ? "medium" : "low",
        category: "cost",
        riskScore: gib > 100 ? 50 : 25,
        estimatedMonthlySavings: savings,
        extraEvidence: { storedGiB: gib },
      }),
    );
  }
  // Encryption with a customer-managed key — informational. Default
  // CloudWatch Logs storage is encrypted by AWS, but no per-customer
  // KMS audit trail.
  if (md.isEncryptedWithCmk === false) {
    out.push(
      emit(r, {
        title: "Log group not encrypted with customer-managed key",
        description: `${r.name ?? r.resourceId} uses default AWS-side encryption only. SOC 2 / FedRAMP-track customers usually need a CMK.`,
        recommendation:
          "Attach a customer-managed KMS key via PutResourcePolicy / AssociateKmsKey. Existing log events stay readable.",
        severity: "low",
        category: "security",
        riskScore: 25,
      }),
    );
  }
  return out;
}

function evaluateOrganizations(
  r: AwsResource,
): Emitted[] {
  if (r.service !== "organizations") return [];
  const md = r.metadata ?? {};
  const out: Emitted[] = [];
  if (r.resourceType === "organization") {
    if (md.hasScpEnabled === false) {
      out.push(
        emit(r, {
          title: "AWS Organizations: Service Control Policies not enabled",
          description:
            "Service Control Policies (SCPs) are not enabled at the org root. Without SCPs, you can't centrally enforce baseline restrictions on member accounts.",
          recommendation:
            "Enable SCPs in the Organizations console root settings, then create at least one preventive policy (e.g. \"deny disabling CloudTrail\" / \"deny regions outside the approved list\").",
          severity: "medium",
          category: "compliance",
          riskScore: 55,
        }),
      );
    }
  }
  if (r.resourceType === "account") {
    if (md.isSuspended === true) {
      out.push(
        emit(r, {
          title: `Suspended AWS account in organization`,
          description: `Account ${md.memberAccountId ?? r.resourceId} is in SUSPENDED state.`,
          recommendation:
            "Investigate why the account was suspended (billing, terms violation). Close it or restore via AWS support.",
          severity: "medium",
          category: "governance",
          riskScore: 50,
        }),
      );
    }
  }
  return out;
}

function evaluateBackup(r: AwsResource): Emitted[] {
  if (r.service !== "backup") return [];
  const md = r.metadata ?? {};
  const out: Emitted[] = [];
  if (r.resourceType === "vault") {
    if (md.usesCustomerKey === false) {
      // Backup vaults default to AWS-managed key. Customer-managed key
      // is a compliance-track requirement; surface as low.
      out.push(
        emit(r, {
          title: "Backup vault uses AWS-managed KMS key",
          description: `${r.name ?? r.resourceId} encrypts recovery points with the default aws/backup key. SOC 2 / HIPAA tracks often require a customer-managed key.`,
          recommendation:
            "Recreate the vault with a customer-managed KMS key. AWS Backup keys can't be changed in place.",
          severity: "low",
          category: "compliance",
          riskScore: 25,
        }),
      );
    }
    const failed = typeof md.recentFailedJobs === "number" ? md.recentFailedJobs : 0;
    if (failed > 0) {
      out.push(
        emit(r, {
          title: `Backup vault has ${failed} recent failed job${failed === 1 ? "" : "s"}`,
          description: `${r.name ?? r.resourceId} had ${failed} failed backup job${failed === 1 ? "" : "s"} in the last 7 days. Recovery points may be missing for protected resources.`,
          recommendation:
            "Open the Backup console > Jobs tab and triage failed jobs. Common causes: missing IAM perms on the backup role, source resource in a state that blocks backup (e.g. RDS being modified).",
          severity: "high",
          category: "reliability",
          riskScore: 75,
        }),
      );
    }
  }
  if (r.resourceType === "service-state") {
    if (md.vaultCount === 0 && md.planCount === 0) {
      out.push(
        emit(r, {
          title: "AWS Backup has no vaults or plans configured",
          description: `${r.region ?? "?"} has no AWS Backup configuration. If you depend on point-in-time recovery for RDS / DynamoDB / EBS / EFS, you're relying on per-service settings only.`,
          recommendation:
            "Create a centralized backup plan in AWS Backup. One plan with tags-based resource selection covers RDS + DynamoDB + EBS + EFS + FSx in one config.",
          severity: "medium",
          category: "reliability",
          riskScore: 55,
        }),
      );
    }
  }
  return out;
}

function evaluateSqs(r: AwsResource): Emitted[] {
  if (r.service !== "sqs" || r.resourceType !== "queue") return [];
  const md = r.metadata ?? {};
  const out: Emitted[] = [];
  if (md.policyAllowsPublic === true) {
    out.push(
      emit(r, {
        title: "SQS queue policy allows public access",
        description: `${r.name ?? r.resourceId} grants access to Principal: *.`,
        recommendation:
          "Tighten the queue policy to specific account IDs / service principals. SQS sometimes ends up public via legacy IaC templates.",
        severity: "critical",
        category: "security",
        riskScore: 90,
      }),
    );
  }
  if (md.isEncrypted === false) {
    out.push(
      emit(r, {
        title: "SQS queue not encrypted",
        description: `${r.name ?? r.resourceId} has neither SSE-KMS nor SSE-SQS enabled. Messages sit in AWS storage in plaintext.`,
        recommendation:
          "Enable SSE-KMS (recommended) or SSE-SQS in the queue settings.",
        severity: "medium",
        category: "security",
        riskScore: 55,
      }),
    );
  }
  if (md.hasDeadLetterQueue === false) {
    out.push(
      emit(r, {
        title: "SQS queue has no dead-letter queue configured",
        description: `${r.name ?? r.resourceId} drops messages that exceed maxReceiveCount with no place to inspect them.`,
        recommendation:
          "Configure a redrive policy pointing at a DLQ. Set MaxReceiveCount to 3-5 depending on consumer reliability.",
        severity: "low",
        category: "reliability",
        riskScore: 30,
      }),
    );
  }
  return out;
}

function evaluateSns(r: AwsResource): Emitted[] {
  if (r.service !== "sns" || r.resourceType !== "topic") return [];
  const md = r.metadata ?? {};
  const out: Emitted[] = [];
  if (md.policyAllowsPublic === true) {
    out.push(
      emit(r, {
        title: "SNS topic policy allows public access",
        description: `${r.name ?? r.resourceId} grants Subscribe / Publish to Principal: *.`,
        recommendation:
          "Tighten the topic policy to specific account IDs / service principals.",
        severity: "high",
        category: "security",
        riskScore: 80,
      }),
    );
  }
  if (md.isEncrypted === false) {
    out.push(
      emit(r, {
        title: "SNS topic not encrypted",
        description: `${r.name ?? r.resourceId} has no KMS key configured. Messages in transit are TLS-encrypted but the topic itself stores no SSE marker.`,
        recommendation:
          "Set a KMS key on the topic (Topic attributes → Encryption). Costs only the KMS request rate, usually pennies/mo.",
        severity: "low",
        category: "security",
        riskScore: 30,
      }),
    );
  }
  return out;
}

function evaluateStepFunctions(
  r: AwsResource,
): Emitted[] {
  if (r.service !== "step-functions" || r.resourceType !== "state-machine") {
    return [];
  }
  const md = r.metadata ?? {};
  const ageDays = typeof md.ageDays === "number" ? md.ageDays : null;
  if (ageDays != null && ageDays >= 365) {
    return [
      emit(r, {
        title: `Step Function created ${Math.floor(ageDays / 30)} months ago — verify still in use`,
        description: `${r.name ?? r.resourceId} is over a year old. Long-lived state machines often outlive the workflows they were built for.`,
        recommendation:
          "Check recent execution history in the Step Functions console. If unused, delete the state machine.",
        severity: "low",
        category: "governance",
        riskScore: 20,
      }),
    ];
  }
  return [];
}

function evaluateEventBridge(
  r: AwsResource,
): Emitted[] {
  if (r.service !== "eventbridge") return [];
  const md = r.metadata ?? {};
  const out: Emitted[] = [];
  if (r.resourceType === "rule") {
    if (md.hasTargets === false && md.isDisabled === false) {
      out.push(
        emit(r, {
          title: "EventBridge rule has no targets",
          description: `${r.name ?? r.resourceId} matches events but has nowhere to send them.`,
          recommendation:
            "Either attach the intended target (Lambda, SQS, SNS, Step Function...) or delete the rule.",
          severity: "low",
          category: "governance",
          riskScore: 25,
        }),
      );
    }
  }
  if (r.resourceType === "event-bus" && md.policyAllowsPublic === true) {
    out.push(
      emit(r, {
        title: "EventBridge event bus policy allows public access",
        description: `${r.name ?? r.resourceId} grants PutEvents to Principal: *.`,
        recommendation:
          "Tighten the bus policy to specific source accounts. Public buses are a malicious-event-injection risk.",
        severity: "high",
        category: "security",
        riskScore: 75,
      }),
    );
  }
  return out;
}

// ─────────────────────────────────────────────────────────────────
// Phase C rules — optional services
// ─────────────────────────────────────────────────────────────────

function evaluateRedshift(r: AwsResource): Emitted[] {
  if (r.service !== "redshift" || r.resourceType !== "cluster") return [];
  const md = r.metadata ?? {};
  const out: Emitted[] = [];
  if (md.publiclyAccessible === true) {
    out.push(
      emit(r, {
        title: "Redshift cluster is publicly accessible",
        description: `${r.name ?? r.resourceId} accepts connections from the public internet.`,
        recommendation:
          "Set PubliclyAccessible=false and place the cluster in a private subnet.",
        severity: "critical",
        category: "security",
        riskScore: 95,
      }),
    );
  }
  if (md.encrypted === false) {
    out.push(
      emit(r, {
        title: "Redshift cluster not encrypted at rest",
        description: `${r.name ?? r.resourceId} stores data unencrypted.`,
        recommendation:
          "Enable encryption via the modify cluster API. Encryption can be applied in place but does require a cluster restart.",
        severity: "high",
        category: "security",
        riskScore: 75,
      }),
    );
  }
  if (md.backupsEnabled === false) {
    out.push(
      emit(r, {
        title: "Redshift cluster has no automated snapshots",
        description: `${r.name ?? r.resourceId} has AutomatedSnapshotRetentionPeriod set to 0 — no point-in-time recovery.`,
        recommendation:
          "Set retention to at least 7 days. Backups are free up to the cluster's provisioned storage size.",
        severity: "medium",
        category: "reliability",
        riskScore: 55,
      }),
    );
  }
  return out;
}

function evaluateOpenSearch(r: AwsResource): Emitted[] {
  if (r.service !== "opensearch" || r.resourceType !== "domain") return [];
  const md = r.metadata ?? {};
  const out: Emitted[] = [];
  if (md.isInVpc === false) {
    out.push(
      emit(r, {
        title: "OpenSearch domain has a public endpoint",
        description: `${r.name ?? r.resourceId} is reachable on the internet, gated only by its access policy.`,
        recommendation:
          "Migrate to a VPC-only endpoint. Public-endpoint domains can't be moved into a VPC in place — create a new VPC-based domain and reindex.",
        severity: "high",
        category: "security",
        riskScore: 80,
      }),
    );
  }
  if (md.policyAllowsPublic === true) {
    out.push(
      emit(r, {
        title: "OpenSearch access policy allows \"Principal: *\"",
        description: `${r.name ?? r.resourceId} grants access to any principal.`,
        recommendation:
          "Restrict the access policy to specific principals + IP ranges, or move behind a VPC endpoint.",
        severity: "critical",
        category: "security",
        riskScore: 90,
      }),
    );
  }
  if (md.encryptionAtRestEnabled === false) {
    out.push(
      emit(r, {
        title: "OpenSearch domain not encrypted at rest",
        description: `${r.name ?? r.resourceId} stores indices unencrypted.`,
        recommendation:
          "Encryption at rest can't be enabled in place. Snapshot, restore into a new encrypted domain, and cut over.",
        severity: "high",
        category: "security",
        riskScore: 70,
      }),
    );
  }
  if (md.nodeToNodeEncryptionEnabled === false) {
    out.push(
      emit(r, {
        title: "OpenSearch domain has no node-to-node encryption",
        description: `${r.name ?? r.resourceId} sends data between cluster nodes in plaintext.`,
        recommendation:
          "Enable node-to-node encryption. Same constraint as at-rest — requires migrating to a new domain.",
        severity: "medium",
        category: "security",
        riskScore: 55,
      }),
    );
  }
  return out;
}

function evaluateDocdb(r: AwsResource): Emitted[] {
  if (r.service !== "docdb" || r.resourceType !== "cluster") return [];
  const md = r.metadata ?? {};
  const out: Emitted[] = [];
  if (md.storageEncrypted === false) {
    out.push(
      emit(r, {
        title: "DocumentDB cluster not encrypted at rest",
        description: `${r.name ?? r.resourceId} stores data unencrypted. Cannot be enabled after creation — must recreate.`,
        recommendation:
          "Snapshot, restore into a new encrypted cluster, then cut over the application.",
        severity: "high",
        category: "security",
        riskScore: 70,
      }),
    );
  }
  if (typeof md.backupRetentionPeriod === "number" && md.backupRetentionPeriod < 7) {
    out.push(
      emit(r, {
        title: `DocumentDB cluster backup retention is ${md.backupRetentionPeriod}d`,
        description: `${r.name ?? r.resourceId} keeps backups for fewer than 7 days. Short windows make accidental-delete recovery harder.`,
        recommendation:
          "Increase BackupRetentionPeriod to at least 7 days. Backups are stored at standard S3 rates.",
        severity: "medium",
        category: "reliability",
        riskScore: 50,
      }),
    );
  }
  return out;
}

function evaluateNeptune(r: AwsResource): Emitted[] {
  if (r.service !== "neptune" || r.resourceType !== "cluster") return [];
  const md = r.metadata ?? {};
  const out: Emitted[] = [];
  if (md.storageEncrypted === false) {
    out.push(
      emit(r, {
        title: "Neptune cluster not encrypted at rest",
        description: `${r.name ?? r.resourceId} stores graph data unencrypted.`,
        recommendation:
          "Snapshot + restore into a new encrypted cluster.",
        severity: "high",
        category: "security",
        riskScore: 70,
      }),
    );
  }
  if (typeof md.backupRetentionPeriod === "number" && md.backupRetentionPeriod < 7) {
    out.push(
      emit(r, {
        title: `Neptune cluster backup retention is ${md.backupRetentionPeriod}d`,
        description: `${r.name ?? r.resourceId} keeps backups for fewer than 7 days.`,
        recommendation: "Increase BackupRetentionPeriod to at least 7 days.",
        severity: "medium",
        category: "reliability",
        riskScore: 50,
      }),
    );
  }
  return out;
}

function evaluateWaf(r: AwsResource): Emitted[] {
  if (r.service !== "waf" || r.resourceType !== "web-acl") return [];
  const md = r.metadata ?? {};
  const out: Emitted[] = [];
  // An ACL with no managed rule groups + DefaultAction=Allow is the
  // canonical shape of an "empty WAF that does nothing." Flag both.
  if (
    md.managedRuleGroupCount === 0 &&
    md.defaultActionAllow === true
  ) {
    out.push(
      emit(r, {
        title: "WAF Web ACL is empty (no managed rule groups, default Allow)",
        description: `${r.name ?? r.resourceId} doesn't have any managed rule groups (AWS Core, Known Bad Inputs, etc.) and defaults to Allow — it provides no actual protection.`,
        recommendation:
          "Add AWS Managed Rules — at minimum AWSManagedRulesCommonRuleSet + AWSManagedRulesKnownBadInputsRuleSet. Both are included in WAF's base pricing.",
        severity: "medium",
        category: "security",
        riskScore: 60,
      }),
    );
  }
  if (md.loggingEnabled === false) {
    out.push(
      emit(r, {
        title: "WAF Web ACL has no logging configuration",
        description: `${r.name ?? r.resourceId} doesn't ship logs anywhere — attack patterns can't be reviewed or alerted on.`,
        recommendation:
          "Configure a logging destination (CloudWatch Logs, Kinesis Firehose, or S3) on the Web ACL.",
        severity: "low",
        category: "observability",
        riskScore: 30,
      }),
    );
  }
  return out;
}

function evaluateShield(r: AwsResource): Emitted[] {
  if (r.service !== "shield" || r.resourceType !== "service-state") return [];
  // Phase 20.C Shield rule fires only when Advanced is enabled but
  // critical public resources (CloudFront, Route 53, ALB, Global
  // Accelerator) aren't protected — would require cross-referencing
  // with the other scanners' output. Left as a future enhancement.
  // For now, no per-resource rule — the inventory itself is the value.
  return [];
}

function evaluateNetworkFirewall(
  r: AwsResource,
): Emitted[] {
  if (r.service !== "network-firewall" || r.resourceType !== "firewall") return [];
  const md = r.metadata ?? {};
  if (md.loggingEnabled === false) {
    return [
      emit(r, {
        title: "Network Firewall has no logging configured",
        description: `${r.name ?? r.resourceId} doesn't ship flow / alert logs anywhere. Attack visibility is zero.`,
        recommendation:
          "Configure a logging destination (CloudWatch Logs, Kinesis Firehose, or S3) for FLOW and ALERT log types.",
        severity: "medium",
        category: "observability",
        riskScore: 50,
      }),
    ];
  }
  return [];
}

function evaluateGlobalAccelerator(
  r: AwsResource,
): Emitted[] {
  if (r.service !== "global-accelerator" || r.resourceType !== "accelerator") {
    return [];
  }
  const md = r.metadata ?? {};
  if (md.enabled === true && md.endpointCount === 0) {
    return [
      emit(r, {
        title: "Global Accelerator has no endpoints",
        description: `${r.name ?? r.resourceId} is enabled but routes to zero endpoint resources. Bills hourly (~$18/mo) for no traffic.`,
        recommendation:
          "If unused, disable or delete the accelerator. Otherwise attach the intended endpoint groups (ALB / NLB / EIP / EC2).",
        severity: "medium",
        category: "cost",
        riskScore: 50,
        estimatedMonthlySavings: 18,
      }),
    ];
  }
  return [];
}

function evaluateGlue(r: AwsResource): Emitted[] {
  if (r.service !== "glue") return [];
  const md = r.metadata ?? {};
  if (r.resourceType === "crawler" && md.lastCrawlStatus === "FAILED") {
    return [
      emit(r, {
        title: "Glue crawler last run failed",
        description: `${r.name ?? r.resourceId} last completed with FAILED status: ${md.lastCrawlMessage ?? "no message"}.`,
        recommendation:
          "Inspect the crawler's CloudWatch Logs. Common causes are missing IAM perms on the target store or schema-change errors.",
        severity: "medium",
        category: "reliability",
        riskScore: 50,
      }),
    ];
  }
  return [];
}

function evaluateAthena(r: AwsResource): Emitted[] {
  if (r.service !== "athena" || r.resourceType !== "workgroup") return [];
  const md = r.metadata ?? {};
  const out: Emitted[] = [];
  if (md.isResultEncrypted === false) {
    out.push(
      emit(r, {
        title: "Athena workgroup query results aren't encrypted",
        description: `${r.name ?? r.resourceId} writes query results to ${md.resultOutputLocation ?? "S3"} without encryption.`,
        recommendation:
          "Set ResultConfiguration.EncryptionConfiguration on the workgroup to SSE_S3 or SSE_KMS.",
        severity: "medium",
        category: "security",
        riskScore: 50,
      }),
    );
  }
  if (
    md.bytesScannedCutoffPerQuery == null ||
    md.bytesScannedCutoffPerQuery === 0
  ) {
    out.push(
      emit(r, {
        title: "Athena workgroup has no per-query data-scan cap",
        description: `${r.name ?? r.resourceId} has no BytesScannedCutoffPerQuery limit. A runaway query can scan terabytes ($5+/TB).`,
        recommendation:
          "Set a sensible per-query cap (e.g. 1 TB) on the workgroup configuration to prevent surprise bills.",
        severity: "low",
        category: "cost",
        riskScore: 30,
      }),
    );
  }
  return out;
}

function evaluateKinesis(r: AwsResource): Emitted[] {
  if (r.service !== "kinesis" || r.resourceType !== "stream") return [];
  const md = r.metadata ?? {};
  if (md.isEncrypted === false) {
    return [
      emit(r, {
        title: "Kinesis stream not encrypted at rest",
        description: `${r.name ?? r.resourceId} has EncryptionType=NONE.`,
        recommendation:
          "Enable KMS encryption via PutEncryption on the stream. No application impact; existing data is encrypted as it's re-written.",
        severity: "medium",
        category: "security",
        riskScore: 55,
      }),
    ];
  }
  return [];
}

function evaluateMsk(r: AwsResource): Emitted[] {
  if (r.service !== "msk" || r.resourceType !== "cluster") return [];
  const md = r.metadata ?? {};
  const out: Emitted[] = [];
  // Public access is only available on provisioned clusters and is
  // explicitly opt-in. If on, surface as a high finding.
  if (md.isPublicAccessOn === true) {
    out.push(
      emit(r, {
        title: "MSK cluster has public access enabled",
        description: `${r.name ?? r.resourceId} has SERVICE_PROVIDED_EIPS public access on. Brokers are reachable on the internet.`,
        recommendation:
          "Turn off PublicAccess via UpdateConnectivity. Public Kafka is a non-standard exposure.",
        severity: "high",
        category: "security",
        riskScore: 75,
      }),
    );
  }
  if (md.isProvisioned === true && md.encryptionInTransitInCluster === false) {
    out.push(
      emit(r, {
        title: "MSK cluster has in-transit encryption disabled inside the cluster",
        description: `${r.name ?? r.resourceId} doesn't encrypt traffic between brokers. Inter-broker replication leaks plaintext.`,
        recommendation:
          "Enable EncryptionInTransit.InCluster on the cluster's encryption info.",
        severity: "medium",
        category: "security",
        riskScore: 55,
      }),
    );
  }
  return out;
}

function evaluateEmr(r: AwsResource): Emitted[] {
  if (r.service !== "emr" || r.resourceType !== "cluster") return [];
  const md = r.metadata ?? {};
  if (md.hasSecurityConfiguration === false && md.state === "RUNNING") {
    return [
      emit(r, {
        title: "EMR cluster has no security configuration",
        description: `${r.name ?? r.resourceId} runs without an EMR security configuration. Encryption at rest, in transit, and EMRFS protections are all off.`,
        recommendation:
          "Recreate the cluster with a security configuration attached. EMR doesn't allow attaching a config to a running cluster.",
        severity: "medium",
        category: "security",
        riskScore: 55,
      }),
    ];
  }
  return [];
}

function evaluateMarketplace(
  r: AwsResource,
): Emitted[] {
  if (
    r.service !== "marketplace-subscriptions" ||
    r.resourceType !== "subscription"
  ) {
    return [];
  }
  const md = r.metadata ?? {};
  const cost = typeof md.aggregateCost === "number" ? md.aggregateCost : 0;
  // Surface expensive Marketplace subscriptions for review — anything
  // over $500/period (30 days). Doesn't claim wasteful, just visible.
  if (cost >= 500) {
    return [
      emit(r, {
        title: `Expensive Marketplace subscription: $${Math.round(cost)} / ${md.lookbackDays ?? 30}d`,
        description: `Marketplace usage type "${md.usageType ?? r.name}" cost $${Math.round(cost)} over the last ${md.lookbackDays ?? 30} days. Worth periodic review.`,
        recommendation:
          "Confirm the subscription is still needed. AWS Marketplace doesn't auto-renew silently the way Subscriptions does for some products, but unused subscriptions accumulate over time.",
        severity: cost >= 5000 ? "medium" : "low",
        category: "cost",
        riskScore: cost >= 5000 ? 45 : 25,
        estimatedMonthlySavings: cost >= 5000 ? Math.round(cost) : null,
      }),
    ];
  }
  return [];
}

function evaluateAuroraServerlessV2(
  r: AwsResource,
): Emitted[] {
  // Aurora Serverless v2 — fires only on the cluster-shape resource
  // type emitted by the enhanced RDS scanner.
  if (r.service !== "rds" || r.resourceType !== "aurora-cluster") return [];
  const md = r.metadata ?? {};
  const out: Emitted[] = [];

  // Storage encryption + backup retention apply to all Aurora clusters
  // (not just serverless). Cluster-level versions of the existing
  // instance-level rules.
  if (md.storageEncrypted === false) {
    out.push(
      emit(r, {
        title: "Aurora cluster not encrypted at rest",
        description: `${r.name ?? r.resourceId} stores data unencrypted. Encryption can only be set at cluster creation.`,
        recommendation:
          "Snapshot, restore into a new encrypted cluster, then cut over the application endpoint.",
        severity: "high",
        category: "security",
        riskScore: 75,
      }),
    );
  }
  if (
    typeof md.backupRetentionPeriod === "number" &&
    md.backupRetentionPeriod < 7
  ) {
    out.push(
      emit(r, {
        title: `Aurora cluster backup retention is ${md.backupRetentionPeriod}d`,
        description: `${r.name ?? r.resourceId} keeps backups for fewer than 7 days.`,
        recommendation:
          "Increase BackupRetentionPeriod to at least 7 days. Aurora backups don't take extra storage up to the cluster's size.",
        severity: "medium",
        category: "reliability",
        riskScore: 50,
      }),
    );
  }

  // Serverless v2-specific: a max ACU > 16 means the cluster can burst
  // to >$1,500 / month at peak. Flag for review — the customer may
  // have set the ceiling defensively without realizing the cost
  // implication.
  if (md.isServerlessV2 === true) {
    const maxAcu =
      typeof md.serverlessMaxCapacity === "number"
        ? md.serverlessMaxCapacity
        : null;
    if (maxAcu != null && maxAcu > 16) {
      out.push(
        emit(r, {
          title: `Aurora Serverless v2 max capacity set high (${maxAcu} ACUs)`,
          description: `${r.name ?? r.resourceId} can burst to ${maxAcu} ACUs (~$${Math.round(maxAcu * 0.12 * 730)}/mo at full burn). Confirm this is intentional.`,
          recommendation:
            "Set MaxCapacity to the lowest value that covers your peak workload. Aurora Serverless v2 bills per-ACU-hour, so the ceiling = your worst-case monthly bill for the cluster.",
          severity: "low",
          category: "cost",
          riskScore: 35,
          extraEvidence: {
            minCapacity: md.serverlessMinCapacity ?? null,
            maxCapacity: maxAcu,
          },
        }),
      );
    }
  }
  return out;
}

function evaluateMissingTags(r: AwsResource): Emitted[] {
  if (SERVICES_EXEMPT_FROM_REQUIRED_TAGS.has(r.service)) return [];
  const tags = r.tags ?? {};
  const missing = REQUIRED_TAGS.filter((k) => !tags[k]);
  if (missing.length === 0) return [];
  return [
    emit(r, {
      title: `Missing required tag${missing.length === 1 ? "" : "s"}: ${missing.join(", ")}`,
      description: `${r.name ?? r.resourceId} doesn't carry the workspace's required ${missing.join(" and ")} tag${missing.length === 1 ? "" : "s"}.`,
      recommendation: `Add the missing tag${missing.length === 1 ? "" : "s"} so cost allocation and ownership are clear.`,
      severity: "low",
      category: "governance",
      riskScore: 20,
      extraEvidence: { missing },
    }),
  ];
}
