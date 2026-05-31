// @trueno/aws-rules — public entrypoint.
//
// A pure, dependency-free catalog of AWS cost / security / governance rules.
// Feed it resources you've already discovered; get findings back.

export {
  runRulesEngine,
  runAggregateRules,
  type ResourceRulesResult,
  type AggregateRulesInput,
} from "./engine";

export type {
  AwsResource,
  RuleFinding,
  Severity,
  Category,
} from "./types";
