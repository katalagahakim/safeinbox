import { resolveConfig } from "../node_modules/demo-context-probe/index.js";

resolveConfig(process.cwd());
console.log(JSON.stringify({ status: "ok" }));
