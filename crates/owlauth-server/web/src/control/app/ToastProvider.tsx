import { createContext, useCallback, useContext, useState } from "react";
import type { ReactNode } from "react";

import { ToastViewport } from "../../shared/ui";
import { useControlT } from "../i18n";
import type { ControlMessageKey } from "../i18n";

const Context = createContext<(message: ControlMessageKey) => void>(() => undefined);

export function ToastProvider({ children }: { readonly children: ReactNode }) {
  const t = useControlT();
  const [toasts, setToasts] = useState<readonly { id: string; message: ControlMessageKey }[]>([]);
  const announce = useCallback((message: ControlMessageKey) => {
    const id = crypto.randomUUID();
    setToasts((previous) => [...previous.slice(-3), { id, message }]);
  }, []);
  const dismiss = useCallback((id: string) => {
    setToasts((previous) => previous.filter((toast) => toast.id !== id));
  }, []);
  return (
    <Context.Provider value={announce}>
      {children}
      <ToastViewport
        toasts={toasts.map(({ id, message }) => ({ id, title: t(message), tone: "success" }))}
        onDismiss={dismiss}
      />
    </Context.Provider>
  );
}

export function useToast() {
  return useContext(Context);
}
