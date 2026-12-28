import { spawn } from 'node:child_process';

/** Best-effort desktop notification. Never throws; does nothing where no notifier exists. */
export function desktopNotify(title: string, body: string): void {
  if (process.env.AGENTWALL_NO_NOTIFY) return;
  const cmd =
    process.platform === 'darwin'
      ? ['osascript', ['-e', `display notification ${JSON.stringify(body)} with title ${JSON.stringify(title)}`]]
      : process.platform === 'linux'
        ? ['notify-send', ['--app-name=AgentWall', title, body]]
        : undefined;
  if (!cmd) return;
  try {
    const child = spawn(cmd[0] as string, cmd[1] as string[], { stdio: 'ignore', detached: true });
    child.on('error', () => {});
    child.unref();
  } catch {
    // no notifier installed
  }
}
