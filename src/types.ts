// Public types for @trueno/aws-rules.
//
// The whole point of this package is that it is PURE: a rule receives
// already-fetched AWS resource metadata and returns findings. No AWS SDK,
// no network, no I/O. You fetch the resources however you like (the AWS
// SDK, Steampipe, a CloudQuery dump, fixtures) and shape them into
// `AwsResource`; the engine does the rest.

/** Severity of a finding, lowest to highest. */
export type Severity = "low" | "medium" | "high" | "critical";

/** What kind of problem a finding represents. */
export type Category =
  | "cost"
  | "security"
  | "governance"
  | "performance"
  | "observability"
  | "compliance"
  | "reliability";

/**
 * One AWS resource, already discovered. This is the engine's input unit.
 *
 * `service` / `resourceType` select which rules run (e.g. `service: "s3"`,
 * `resourceType: "bucket"`). `metadata` carries the per-service attributes
 * the rules inspect — see the README's per-service metadata reference for
 * the keys each rule reads (e.g. S3 reads `metadata.publicAccessBlock`).
 */
export type AwsResource = {
  /** 12-digit AWS account id the resource lives in. */
  accountId: string;
  /** AWS region, or null for global services (IAM, CloudFront, Route 53). */
  region: string | null;
  /** Service slug, e.g. "s3", "ec2", "iam", "cloudtrail". */
  service: string;
  /** Resource type within the service, e.g. "bucket", "volume", "trail". */
  resourceType: string;
  /** Service-native id (bucket name, volume id, ARN tail, …). */
  resourceId: string;
  /** Full ARN if known — preferred for the finding's `resourceId`. */
  arn?: string | null;
  /** Human-friendly name, if any. */
  name?: string | null;
  /** Resource tags as a flat map. */
  tags?: Record<string, string>;
  /** Service-specific attributes the rules inspect. */
  metadata?: Record<string, unknown>;
};

/**
 * A finding produced by a rule. Stable, serializable, free of any
 * trueno-internal identifiers — attach your own scan/account context
 * downstream if you need it.
 */
export type RuleFinding = {
  /** Producing module id — always "resource-inventory" here. */
  moduleId: string;
  title: string;
  description: string;
  recommendation: string;
  severity: Severity;
  status?: "open" | "ignored" | "resolved";
  category: Category;
  resourceType: string;
  /** ARN if the resource had one, else its native id. */
  resourceId: string;
  region?: string | null;
  /** Estimated monthly USD savings for cost findings, when computable. */
  estimatedMonthlySavings?: number | null;
  evidence?: Record<string, unknown>;
  metadata?: Record<string, unknown>;
};
