#!/usr/bin/env node
// Bundles src/*.js + demo/app.js into ONE self-contained HTML file (docs/index.html) that works from file://.
// Each ES module is wrapped in its own function scope; imports become lookups in a module table.
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const ORDER = ["src/bytes.js", "src/base58.js", "src/programs.js", "src/tx.js", "src/decode.js", "src/policy.js", "src/injection.js", "src/audit.js", "src/engine.js", "src/rpc.js", "src/ix.js", "src/scenarios.js", "src/index.js", "demo/app.js"];
const modName = (fromFile, spec) => join(dirname(fromFile), spec).replace(/\\/g, "/");

function transform(file, code) {
  const exportsList = [];
  const out = [];
  for (const line of code.split("\n")) {
    let m;
    if ((m = /^import \{([^}]*)\} from "([^"]+)";\s*$/.exec(line))) {
      const names = m[1].split(",").map((s) => s.trim()).filter(Boolean).map((s) => s.replace(/\s+as\s+/, ": "));
      out.push("const { " + names.join(", ") + " } = __M[" + JSON.stringify(modName(file, m[2])) + "];");
    } else if (/^import /.test(line)) {
      throw new Error(file + ": unsupported import form: " + line);
    } else if ((m = /^export \{([^}]*)\} from "([^"]+)";\s*$/.exec(line))) {
      for (const part of m[1].split(",").map((s) => s.trim()).filter(Boolean)) {
        const [src, as] = part.split(/\s+as\s+/);
        exportsList.push(JSON.stringify(as || src) + ": __M[" + JSON.stringify(modName(file, m[2])) + "]." + src);
      }
    } else if ((m = /^export \{([^}]*)\};\s*$/.exec(line))) {
      for (const part of m[1].split(",").map((s) => s.trim()).filter(Boolean)) exportsList.push(JSON.stringify(part) + ": " + part);
    } else if ((m = /^export (async function|function|class|const|let) ([A-Za-z_$][\w$]*)/.exec(line))) {
      exportsList.push(JSON.stringify(m[2]) + ": " + m[2]);
      out.push(line.replace(/^export /, ""));
    } else if (/^export /.test(line)) {
      throw new Error(file + ": unsupported export form: " + line);
    } else out.push(line);
  }
  return "__M[" + JSON.stringify(file) + "] = (function () {\n" + out.join("\n") + "\nreturn { " + exportsList.join(", ") + " };\n})();\n";
}

const bundle = "(function () {\n\"use strict\";\nconst __M = {};\n" + ORDER.map((f) => "// ---- " + f + "\n" + transform(f, readFileSync(join(root, f), "utf8"))).join("\n") + "})();";
if (bundle.includes("<\/script")) throw new Error("bundle contains <\/script");
const html = readFileSync(join(root, "demo/template.html"), "utf8").replace("/*__BUNDLE__*/", () => bundle);
mkdirSync(join(root, "docs"), { recursive: true });
writeFileSync(join(root, "docs/index.html"), html);
console.log("docs/index.html written (" + html.length + " bytes, " + ORDER.length + " modules)");
