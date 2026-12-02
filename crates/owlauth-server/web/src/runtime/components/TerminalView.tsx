import { HostedShell } from "./HostedShell";

export function TerminalView({
  projectName,
  title,
  message,
  wide = false,
}: {
  readonly projectName?: string | undefined;
  readonly title: string;
  readonly message: string;
  readonly wide?: boolean;
}) {
  return (
    <HostedShell projectName={projectName} title={title} subtitle={message} wide={wide} terminal />
  );
}
