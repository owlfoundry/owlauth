import { HostedShell } from "./HostedShell";
import type { TerminalTone } from "./HostedShell";

export function TerminalView({
  projectName,
  title,
  message,
  wide = false,
  tone = "neutral",
}: {
  readonly projectName?: string | undefined;
  readonly title: string;
  readonly message: string;
  readonly wide?: boolean;
  readonly tone?: TerminalTone;
}) {
  return (
    <HostedShell
      projectName={projectName}
      title={title}
      subtitle={message}
      wide={wide}
      terminal={tone}
    />
  );
}
