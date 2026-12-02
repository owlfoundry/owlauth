import { PageHeader } from "../../shared/ui";
import { SmtpConfigurationsPanel } from "../features/smtp/SmtpConfigurationsPanel";

export function DeploymentSmtpPage() {
  return (
    <>
      <PageHeader
        eyebrow="Deployment"
        title="Deployment SMTP"
        description="Manage the default sender for passwordless email."
      />
      <SmtpConfigurationsPanel />
    </>
  );
}
