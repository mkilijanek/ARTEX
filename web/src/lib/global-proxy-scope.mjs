// What the global egress proxy setting covers (GHSA-69mv-fq27-cmv9). Plain strings with no imports, so
// they run under node --test. The settings page shows them. Server side: server/manager.go (ProxyAddr,
// ToolProxyAddr) and server/customtool.go (httpProxyTransport); sandbox side: sandbox/docker.go (the task
// egress proxy has no upstream) and sandbox.FilterPanelEnv (panel proxy variables never reach a worker).

// The paths that use the global proxy, listed one by one: nothing else does.
export const GLOBAL_PROXY_COVERS =
  'Covered: WebFetch, http custom tools with "use recording proxy" on, and, with ARTEX_SANDBOX=off only, the agent\'s local tools (Bash, command custom tools, the browser MCP) through the egress forwarder. Use it to hide the source IP or to egress through a jump host.';

// The paths that do not, including the default sandbox mode's task commands.
export const GLOBAL_PROXY_SANDBOX_EXCEPTION =
  'Not covered: in the default sandbox mode (ARTEX_SANDBOX=required), commands in task workers (Bash and command custom tools) do not use this proxy: they leave through the task\'s egress proxy, which connects to targets directly from the runner host\'s network, and traffic capture does not record them. http custom tools without "use recording proxy" connect directly from the server, and Monitor commands never use this proxy.';

export const GLOBAL_PROXY_STATUS_SET =
  "Configured · only the traffic listed as covered egresses through this proxy; sandboxed task commands connect directly";

export const GLOBAL_PROXY_STATUS_UNSET = "Not configured · target traffic egresses directly";
