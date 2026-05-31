import { describe, it, expect } from "vitest";
import { runRulesEngine, runAggregateRules, type AwsResource } from "../src";

// The engine is pure — these tests are just fixtures in, findings out.

function resource(partial: Partial<AwsResource>): AwsResource {
  return {
    accountId: "123456789012",
    region: "us-east-1",
    service: "ec2",
    resourceType: "instance",
    resourceId: "i-abc",
    // Satisfy the required-tags rule by default so each test isolates the
    // rule it's actually exercising (override per-case where relevant).
    tags: { Environment: "prod", Owner: "platform" },
    ...partial,
  };
}

describe("runRulesEngine", () => {
  it("flags an old unattached EBS volume as a cost finding with savings", () => {
    const { findings, costByResourceId } = runRulesEngine([
      resource({
        service: "ebs",
        resourceType: "volume",
        resourceId: "vol-1",
        metadata: {
          attached: false,
          sizeGiB: 500,
          volumeType: "gp3",
          createdAt: "2020-01-01T00:00:00Z",
        },
      }),
    ]);

    expect(findings).toHaveLength(1);
    const f = findings[0];
    expect(f.category).toBe("cost");
    expect(f.severity).toBe("medium");
    expect(f.estimatedMonthlySavings).toBe(40); // 500 GiB * $0.08
    expect(costByResourceId.get("vol-1")).toBe(55);
  });

  it("does not flag an attached volume", () => {
    const { findings } = runRulesEngine([
      resource({
        service: "ebs",
        resourceType: "volume",
        resourceId: "vol-2",
        metadata: { attached: true, sizeGiB: 100 },
      }),
    ]);
    expect(findings).toHaveLength(0);
  });

  it("flags a public S3 bucket as a critical security finding", () => {
    const { findings, riskByResourceId } = runRulesEngine([
      resource({
        service: "s3",
        resourceType: "bucket",
        resourceId: "my-bucket",
        name: "my-bucket",
        region: null,
        metadata: { isPublic: true },
      }),
    ]);

    const critical = findings.find((f) => f.severity === "critical");
    expect(critical).toBeDefined();
    expect(critical?.category).toBe("security");
    expect(riskByResourceId.get("my-bucket")).toBe(95);
  });

  it("returns nothing for a resource no rule matches", () => {
    const { findings } = runRulesEngine([
      resource({ service: "totally-unknown", resourceType: "thing" }),
    ]);
    expect(findings).toHaveLength(0);
  });

  it("is pure — same input yields identical findings", () => {
    const input = [
      resource({
        service: "s3",
        resourceType: "bucket",
        resourceId: "b",
        metadata: { hasLifecyclePolicy: false },
      }),
    ];
    const a = runRulesEngine(input);
    const b = runRulesEngine(input);
    expect(a.findings).toEqual(b.findings);
  });
});

describe("runAggregateRules", () => {
  it("flags an account with no multi-region CloudTrail trail", () => {
    const findings = runAggregateRules({
      resources: [],
      regions: ["us-east-1"],
      awsAccount12: "123456789012",
    });

    const trail = findings.find((f) =>
      f.title.includes("multi-region CloudTrail"),
    );
    expect(trail).toBeDefined();
    expect(trail?.severity).toBe("critical");
    expect(trail?.category).toBe("compliance");
    // Synthetic, stable id so repeated scans upsert instead of stacking.
    expect(trail?.resourceId).toContain("aws-rules:account-state:123456789012");
  });

  it("is satisfied by a healthy multi-region trail", () => {
    const findings = runAggregateRules({
      resources: [
        {
          accountId: "123456789012",
          region: "us-east-1",
          service: "cloudtrail",
          resourceType: "trail",
          resourceId: "t1",
          metadata: { isMultiRegion: true, isLogging: true },
        },
      ],
      regions: ["us-east-1"],
      awsAccount12: "123456789012",
    });

    expect(
      findings.find((f) => f.title.includes("multi-region CloudTrail")),
    ).toBeUndefined();
  });
});
