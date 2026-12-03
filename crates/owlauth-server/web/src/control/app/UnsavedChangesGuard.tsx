import { useControlT } from "../i18n";
import { createContext, useCallback, useContext, useEffect, useState } from "react";
import type { ReactNode } from "react";
import { useBlocker } from "react-router";

import { ConfirmDialog } from "../../shared/ui";

type Register = (id: symbol, dirty: boolean) => void;
const Context = createContext<Register>(() => undefined);

export function UnsavedChangesGuard({ children }: { readonly children: ReactNode }) {
  const t = useControlT();
  const [dirty, setDirty] = useState<ReadonlySet<symbol>>(new Set());
  const register = useCallback<Register>((id, value) => {
    setDirty((previous) => {
      if (previous.has(id) === value) return previous;
      const next = new Set(previous);
      if (value) next.add(id);
      else next.delete(id);
      return next;
    });
  }, []);
  const hasChanges = dirty.size > 0;
  const blocker = useBlocker(hasChanges);
  useEffect(() => {
    if (!hasChanges) return;
    const warn = (event: BeforeUnloadEvent) => {
      event.preventDefault();
    };
    window.addEventListener("beforeunload", warn);
    return () => {
      window.removeEventListener("beforeunload", warn);
    };
  }, [hasChanges]);
  return (
    <Context.Provider value={register}>
      {children}
      {blocker.state === "blocked" && (
        <ConfirmDialog
          open
          title={t("discardChangesTitle")}
          description={t("discardChangesDescription")}
          confirmLabel={t("discardChanges")}
          destructive
          onConfirm={blocker.proceed}
          onClose={blocker.reset}
        />
      )}
    </Context.Provider>
  );
}

export function useUnsavedChanges(dirty: boolean) {
  const register = useContext(Context);
  useEffect(() => {
    if (!dirty) return;
    const id = Symbol();
    register(id, true);
    return () => {
      register(id, false);
    };
  }, [dirty, register]);
}
