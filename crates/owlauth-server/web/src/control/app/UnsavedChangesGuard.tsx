import { useControlT } from "../i18n";
import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { useBlocker } from "react-router";

import { ConfirmDialog } from "../../shared/ui";

type Register = (id: symbol, dirty: boolean) => void;
const Context = createContext<Register>(() => undefined);
type AfterDiscard = <T>(navigate: () => T) => T;
const DiscardContext = createContext<AfterDiscard>((navigate) => navigate());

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
  const discarding = useRef(false);
  const afterDiscard = useCallback<AfterDiscard>((navigate) => {
    discarding.current = true;
    try {
      return navigate();
    } finally {
      discarding.current = false;
    }
  }, []);
  const blocker = useBlocker(() => hasChanges && !discarding.current);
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
      <DiscardContext.Provider value={afterDiscard}>{children}</DiscardContext.Provider>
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

export function useAfterDiscard() {
  return useContext(DiscardContext);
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
