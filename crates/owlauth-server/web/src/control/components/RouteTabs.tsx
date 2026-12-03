import type { ControlMessageKey } from "../i18n";
import { useControlT } from "../i18n";
import { Link, useLocation } from "react-router";

import { tabBarClassName, tabItemClassName } from "../../shared/ui";

export function useRouteTabs<Id extends string>(
  tabs: readonly { readonly id: Id; readonly label: ControlMessageKey }[],
  fallback: Id,
) {
  const t = useControlT();
  const location = useLocation();
  const search = new URLSearchParams(location.search);
  const requested = search.get("tab");
  const active = tabs.find(({ id }) => id === requested)?.id ?? fallback;
  return {
    active,
    bar: (
      <nav aria-label={t("details")} className={tabBarClassName}>
        {tabs.map(({ id, label }) => {
          const params = new URLSearchParams(location.search);
          params.set("tab", id);
          return (
            <Link
              key={id}
              to={{ pathname: location.pathname, search: params.toString() }}
              aria-current={id === active ? "page" : undefined}
              className={tabItemClassName(id === active)}
            >
              {t(label)}
            </Link>
          );
        })}
      </nav>
    ),
  };
}
