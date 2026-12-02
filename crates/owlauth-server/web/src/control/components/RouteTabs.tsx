import { useLocation } from "react-router";

import { Tabs } from "../../shared/ui";

export function useRouteTabs<Id extends string>(
  tabs: readonly { readonly id: Id; readonly label: string }[],
  fallback: Id,
) {
  const location = useLocation();
  const search = new URLSearchParams(location.search);
  const requested = search.get("tab");
  const active = tabs.find(({ id }) => id === requested)?.id ?? fallback;
  return {
    active,
    bar: (
      <Tabs
        label="Details"
        activeId={active}
        mode="link"
        tabs={tabs.map(({ id, label }) => {
          const params = new URLSearchParams(location.search);
          params.set("tab", id);
          return { id, label, to: { pathname: location.pathname, search: params.toString() } };
        })}
      />
    ),
  };
}
