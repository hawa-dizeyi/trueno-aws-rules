# trueno-aws-rules

A **pure, dependency-free** catalog of AWS cost, security, governance,
performance, and reliability rules. Feed it AWS resources you've already
discovered; get back structured findings.

No AWS SDK. No network calls. No I/O. The rules take already-fetched resource
metadata as input and return findings — that boundary is the whole point. You
own how resources are fetched (the AWS SDK, [Steampipe], a [CloudQuery] dump,
fixtures in a test); this library owns the *judgement*.

It powers the scanning engine at [trueno](https://trueno.io) and is published
under MIT so you can audit, reuse, or extend the rules yourself.

[Steampipe]: https://steampipe.io
[CloudQuery]: https://www.cloudquery.io

## Install

```bash
npm install trueno-aws-rules
```

## Quick start

```ts
import { runRulesEngine, type AwsResource } from "trueno-aws-rules";

// You fetch these however you like — SDK, Steampipe, a JSON export.
const resources: AwsResource[] = [
  {
    accountId: "123456789012",
    region: "us-east-1",
    service: "ebs",
    resourceType: "volume",
    resourceId: "vol-0abc123",
    tags: { Environment: "prod", Owner: "platform" },
    metadata: { attached: false, sizeGiB: 500, volumeType: "gp3", createdAt: "2023-01-01T00:00:00Z" },
  },
];

const { findings, riskByResourceId, costByResourceId } = runRulesEngine(resources);

for (const f of findings) {
  console.log(`[${f.severity}] ${f.title} — ${f.recommendation}`);
  // → [medium] Unattached EBS volume older than 30d — Snapshot and delete, …
}
```

Each finding is a plain, serializable object:

```ts
type RuleFinding = {
  moduleId: string;          // "resource-inventory"
  title: string;
  description: string;
  recommendation: string;
  severity: "low" | "medium" | "high" | "critical";
  category: "cost" | "security" | "governance" | "performance"
          | "observability" | "compliance" | "reliability";
  resourceType: string;
  resourceId: string;        // ARN if available, else the native id
  region?: string | null;
  estimatedMonthlySavings?: number | null;  // for cost findings
  evidence?: Record<string, unknown>;
  metadata?: Record<string, unknown>;
};
```

`riskByResourceId` / `costByResourceId` give you the peak risk (0–100) and cost
(0–100) score any rule assigned to each resource — handy for ranking.

## Account-wide rules

Some checks are about the *absence* of something across the whole account
(no multi-region CloudTrail, no AWS Config recorder, no budgets, low Savings
Plans utilization). Those live in `runAggregateRules`:

```ts
import { runAggregateRules } from "trueno-aws-rules";

const findings = runAggregateRules({
  resources,                  // the same resource list
  regions: ["us-east-1", "eu-west-1"], // regions your scan actually covered
  awsAccount12: "123456789012",        // 12-digit account id (keys the synthetic finding)
});
```

## The `AwsResource` shape

Rules dispatch on `service` + `resourceType` and read service-specific keys off
`metadata`. For example the S3 rules read `metadata.isPublic`,
`metadata.hasPublicAccessBlock`, and `metadata.hasLifecyclePolicy`; the EBS rule
reads `metadata.attached`, `metadata.sizeGiB`, and `metadata.createdAt`. A
resource whose `service`/`resourceType` no rule recognizes simply yields no
findings, so it's safe to pass everything you discover.

The metadata keys each rule expects mirror the field names in the AWS API
responses — read [`src/engine.ts`](./src/engine.ts) (it's flat, commented, and
each rule guards its own inputs) to see exactly what a given service rule looks
at.

## Coverage

58 service evaluators spanning ~140 distinct findings across:

> api-gateway · athena · backup · budgets · cloudfront · cloudtrail ·
> cloudwatch (alarms + logs) · config · cost-optimization-hub · docdb ·
> dynamodb · ebs · ec2 · ecr · ecs · efs · eks · elasticache · emr ·
> eventbridge · fsx · global-accelerator · glue · guardduty · iam · inspector ·
> kinesis · kms · lambda · load-balancer · macie · marketplace · msk · neptune ·
> network-firewall · opensearch · organizations · rds · redshift ·
> reserved-instances · route53 · s3 · savings-plans · secrets-manager ·
> security-group · security-hub · shield · sns · sqs · ssm-parameter ·
> step-functions · vpc · waf — plus required-tag governance.

## Purity guarantee

The published bundle has **zero runtime dependencies**. The rules are
deterministic: same input → same findings. That makes them trivially testable
and safe to run anywhere (a Lambda, a CI step, the browser). See
[`test/engine.test.ts`](./test/engine.test.ts).

## How this package is maintained

The rule logic is generated from trueno's private engine by
[`scripts/extract.mjs`](./scripts/extract.mjs), which strips the proprietary
scanner/persistence/account context and inlines the public types. The scanners,
assume-role/session handling, and persistence stay private by design — only the
rule *catalog* is open source.

## License

MIT © Gigant Technology
