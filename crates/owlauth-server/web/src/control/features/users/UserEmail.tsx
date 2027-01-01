import { CopyValue } from "../../../shared/ui";
import { useControlT } from "../../i18n";

export function UserEmail({
  email,
  inTable = false,
}: {
  readonly email: string | null | undefined;
  readonly inTable?: boolean;
}) {
  const t = useControlT();
  if (email == null) return "—";
  return (
    <bdi
      dir="ltr"
      className={`inline-flex max-w-[min(100%,16rem)] ${inTable ? "min-w-52" : "min-w-0"}`}
    >
      <CopyValue value={email} label={t("copyEmail")} size="xs" />
    </bdi>
  );
}
