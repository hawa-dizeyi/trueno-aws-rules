// Extraction transform for @trueno/aws-rules (#39).
//
// Reads the private rules engine and emits a pure, dependency-free engine.ts:
//   - strips `server-only` + all `@/...` type imports
//   - inlines the public types via ./types
//   - removes the trueno injection context (scanId / organizationId /
//     awsAccountId) so the OSS API is `evaluate(resource) -> findings`
//
// Run from the package root:  node scripts/extract.mjs
// It is idempotent — re-run after the source engine changes upstream.

import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

const SRC = resolve(
  process.argv[2] ??
    "../../services/aws/inventory/rules-engine.ts",
);
const OUT = resolve("src/engine.ts");

let s = readFileSync(SRC, "utf8");

// 1. Drop the header imports (server-only + the three @/... type imports).
//    Everything up to and including the DiscoveredResource import line goes.
s = s.replace(
  /^import "server-only";[\s\S]*?import type \{ DiscoveredResource \} from "@\/services\/resources\/types";\n/,
  "",
);

// 2. Rename the trueno-internal types to the package's public names.
s = s.replaceAll("DiscoveredResource", "AwsResource");
s = s.replaceAll("InsertFindingInput", "RuleFinding");
s = s.replaceAll("FindingSeverity", "Severity");
s = s.replaceAll("FindingCategory", "Category");

// 3. Remove the RuleContext type and every place ctx is threaded through.
s = s.replace(/type RuleContext = \{[\s\S]*?\};\n\n/, "");
// signatures + the runner/aggregate entry points: `, ctx: RuleContext` (incl. multiline)
s = s.replace(/,\s*ctx: RuleContext/g, "");
// emit() takes ctx as its FIRST param (no leading comma) — strip that too.
s = s.replace(/ctx: RuleContext,\s*/g, "");
// call sites: `evaluateX(r, ctx)` -> `evaluateX(r)`
s = s.replaceAll(", ctx)", ")");
// emit(ctx, r, ...) -> emit(r, ...)
s = s.replaceAll("emit(ctx, r,", "emit(r,");
// the `ctx,` object property passed into buildAggregateFinding
s = s.replace(/^\s*ctx,\n/gm, "");
// buildAggregateFinding's `ctx: RuleContext;` arg field
s = s.replace(/^\s*ctx: RuleContext;\n/gm, "");

// 4. Drop the injection-context fields from the emitted findings. These were
//    sourced from ctx / the internal account FK and have no meaning OSS-side.
s = s.replace(/^\s*scanId: ctx\.scanId,\n/gm, "");
s = s.replace(/^\s*organizationId: ctx\.organizationId,\n/gm, "");
s = s.replace(/^\s*awsAccountId: r\.awsAccountId,\n/gm, "");
s = s.replace(/^\s*scanId: args\.ctx\.scanId,\n/gm, "");
s = s.replace(/^\s*organizationId: args\.ctx\.organizationId,\n/gm, "");
s = s.replace(/^\s*awsAccountId: args\.awsAccountId,\n/gm, "");

// 4b. Remove the internal aws_accounts FK from the aggregate input + callers.
//     The 12-digit `awsAccount12` (a real AWS id) stays — it keys the
//     synthetic account-state resource id.
s = s.replace(/^\s*\/\*\* Internal aws_accounts\.id[^\n]*\n/gm, "");
s = s.replace(/^\s*awsAccountId: string;\n/gm, "");
s = s.replace(/^\s*awsAccountId: input\.awsAccountId,\n/gm, "");
// Neutralize the synthetic-id namespace (cosmetic; it's just a stable string).
s = s.replaceAll("arn:trueno:account-state:", "aws-rules:account-state:");
// An unused-param guard (`void ctx;`) is dead now that ctx is gone.
s = s.replace(/^\s*void ctx;\n/gm, "");

// 5. Prepend the public type import + a generated-file banner.
const banner = `// AUTO-GENERATED from trueno's private rules engine by scripts/extract.mjs.
// Edit the rules upstream and re-run the extractor; do not hand-edit here.
import type { AwsResource, RuleFinding, Severity, Category } from "./types";

`;
s = banner + s;

writeFileSync(OUT, s);

// Sanity: nothing internal should survive the transform.
const leaks = [
  "server-only",
  "@/services",
  "@/lib",
  "RuleContext",
  "ctx.scanId",
  "void ctx",
  "@aws-sdk",
];
const found = leaks.filter((l) => s.includes(l));
if (found.length) {
  console.error("LEAK: internal references survived:", found);
  process.exit(1);
}
console.log(`extracted -> ${OUT} (${s.split("\n").length} lines, clean)`);
