// Node entry: everything, including the process-wide guard and official 3-phase net.client.socket monitor.
export * from './index.browser.ts';
export { installNodeGuard } from './guard-node.ts';
export { JsonlRouteLog } from './node-log.ts';
export { NodeBypassMonitor, isSupportedNodeBypassVersion, OFFICIAL_NODE_BYPASS_LIMITS } from './bypass-monitor.ts';
export type { BypassMonitorPhase, BypassMonitorSummary, SocketAttemptRecord, UdpEventRecord } from './bypass-monitor.ts';
