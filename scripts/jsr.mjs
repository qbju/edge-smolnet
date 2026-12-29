// Prepares ./jsr: a copy of src/ with Deno-style ".ts" import specifiers, plus jsr.json from package.json.
import { cpSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync, copyFileSync } from "node:fs";
import { join } from "node:path";

const pkg = JSON.parse(readFileSync("package.json", "utf8"));
rmSync("jsr", { recursive: true, force: true });
cpSync("src", "jsr/src", { recursive: true });
const walk = (d) => readdirSync(d).flatMap((f) => (statSync(join(d, f)).isDirectory() ? walk(join(d, f)) : [join(d, f)]));
for (const f of walk("jsr/src")) {
  if (!f.endsWith(".ts") || f.endsWith(".d.ts")) continue;
  const s = readFileSync(f, "utf8").replace(/(from\s+"\.{1,2}\/[^"]+?)\.js"/g, (m, p) => (p.endsWith("vendor/subtls") ? m : `${p}.ts"`));
  writeFileSync(f, s);
}
// let Deno/JSR find the types of the vendored JS
const v = "jsr/src/vendor/subtls.js";
writeFileSync(v, '// @ts-self-types="./subtls.d.ts"\n' + readFileSync(v, "utf8"));
for (const f of ["README.md", "LICENSE"]) copyFileSync(f, join("jsr", f));
cpSync("THIRD_PARTY_LICENSES", "jsr/THIRD_PARTY_LICENSES", { recursive: true });
writeFileSync(
  "jsr/jsr.json",
  JSON.stringify(
    {
      name: pkg.name,
      version: pkg.version,
      license: pkg.license,
      exports: { ".": "./src/index.ts", "./node": "./src/node.ts" },
      publish: { include: ["src", "README.md", "LICENSE", "THIRD_PARTY_LICENSES"] },
    },
    null,
    2,
  ) + "\n",
);
console.log(`jsr/ ready for ${pkg.name}@${pkg.version}`);
