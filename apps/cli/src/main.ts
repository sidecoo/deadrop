// Deadrop CLI entry: installs the process-wide Node egress guard BEFORE any app logic runs.
import { installNodeGuard } from '../../../packages/nym-transport/src/index.ts';

const argv = process.argv.slice(2);
const isOrchestrator =
  argv[0] === 'dual-check' ||
  argv[0] === 'benchmark' ||
  argv[0] === 'verify-bypass' ||
  argv[0] === 'proxy' ||
  argv[0] === 'wrap' ||
  argv[0] === 'send' ||
  argv[0] === 'mainnet-proof' ||
  argv[0] === 'help' ||
  argv.length === 0;

// Single-context commands install the Node guard at process startup; multi-process orchestrators spawn guarded child processes.
const guard = isOrchestrator
  ? undefined
  : installNodeGuard({
      setupHosts: ['validator.nymtech.net'],
      tunnelPorts: [9001],
    });

const { runCli } = await import('./cli.ts');

const code = await runCli(argv, { guard });
guard?.uninstall();
process.exit(code);
