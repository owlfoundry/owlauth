import { useControlT } from "../i18n";
import { PageHeader } from "../../shared/ui";
import { SmtpConfigurationsPanel } from "../features/smtp/SmtpConfigurationsPanel";

export function DeploymentSmtpPage() {
  const t = useControlT();
  return (
    <>
      <PageHeader
        eyebrow={t("deployment")}
        title={t("deploymentSmtp")}
        description={t("deploymentSmtpHelp")}
      />
      <SmtpConfigurationsPanel />
    </>
  );
}
