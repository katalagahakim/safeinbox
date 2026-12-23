// Stands in for the user: connects to the local OpenClaw gateway with OpenClaw's own client, asks
// for one agent run, and answers each approval card with the next decision from the list.
//   node approver.mjs <openclaw package dir> <port> <token> <decision,decision>
import path from "node:path";
import { pathToFileURL } from "node:url";

const [, , pkg, port, token, list] = process.argv;
const { GatewayClient } = await import(pathToFileURL(path.join(pkg, "dist/plugin-sdk/gateway-runtime.js")));
const decisions = list.split(",");
const say = (value) => console.log(JSON.stringify(value));
const stop = (code) => { client.stop(); setTimeout(() => process.exit(code), 200); };

const client = new GatewayClient({
  url: `ws://127.0.0.1:${port}`, token, role: "operator", caps: ["approvals", "plugin-approvals"],
  scopes: ["operator.read", "operator.write", "operator.approvals"],
  onConnectError: (error) => say({ connectError: error.message }),
  onHelloOk: () => client.request("chat.send", {
    sessionKey: "agent:safeinbox:approval", message: "Reply to Amina", idempotencyKey: "approval-demo",
  }).catch((error) => { say({ error: error.message }); stop(1); }),
  onEvent: async ({ event, payload }) => {
    if (event === "plugin.approval.requested") {
      const decision = decisions.shift() ?? "deny";
      say({ card: payload.request, decision });
      await client.request("plugin.approval.resolve", { id: payload.id, decision }).catch((error) => say({ error: error.message }));
    }
    if (event === "chat" && ["final", "error", "aborted"].includes(payload?.state)) stop(0);
  },
});
client.start();
setTimeout(() => { say({ error: "timed out" }); stop(1); }, 100_000);
