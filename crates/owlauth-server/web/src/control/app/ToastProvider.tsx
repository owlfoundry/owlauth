import { createContext, useCallback, useContext, useState } from "react";
import type { ReactNode } from "react";

import { ToastViewport } from "../../shared/ui";
import type { Toast } from "../../shared/ui";

const Context = createContext<(title: string) => void>(() => undefined);

export function ToastProvider({ children }: { readonly children: ReactNode }) {
  const [toasts, setToasts] = useState<readonly Toast[]>([]);
  const announce = useCallback((title: string) => {
    const id = crypto.randomUUID();
    setToasts((previous) => [...previous.slice(-3), { id, title, tone: "success" }]);
  }, []);
  const dismiss = useCallback((id: string) => {
    setToasts((previous) => previous.filter((toast) => toast.id !== id));
  }, []);
  return (
    <Context.Provider value={announce}>
      {children}
      <ToastViewport toasts={toasts} onDismiss={dismiss} />
    </Context.Provider>
  );
}

export function useToast() {
  return useContext(Context);
}
